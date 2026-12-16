# ops/runbooks/ — эксплуатационные runbook-инструкции (`9.3`)

Этот каталог содержит сценарии реагирования на инциденты для некастодиальных хранилищ PQCC (`PqVault` на Arbitrum One). Архитектура v1 **намеренно лишена админских привилегий**: у команды нет `owner`, `pause()`, `upgradeTo()`, прав на вывод средств или смену подписантов клиентов ([site/boundaries.html](../../site/boundaries.html)). Любое реагирование опирается исключительно на встроенные временные замки (`48h` / `7d`), подписи кворумов `signers` / `guardians`, принудительное включение через Ethereum L1 Delayed Inbox и миграцию на новое хранилище.

## 1. SLA и режим дежурства

| Параметр | Значение | Источник / механизм |
|---|---|---|
| Реакция дежурного на `CRITICAL` | **< 1 мин** от включения tx в блок L2 | Поллинг [monitor.mjs](../monitoring/monitor.mjs) (`15s`) + webhook |
| Первичная коммуникация партнёрам | **< 15 мин** (ack) / **< 60 мин** (план действий) | Официальные каналы связи + шаблоны раздела 4 |
| Эскалация L2-цензуры в L1 Delayed Inbox | Через **15 мин** непрерывного отбрасывания tx секвенсором | Прямая отправка через Ethereum L1 Inbox (~24ч, короче `48h`/`7d`) |
| Право на on-chain действие от имени команды | **Нет** (кроме permissionless-вызовов и кэша Stylus) | `expireWithdrawal`, `claimFee`, `cargo stylus cache bid` |

---

## 2. Матрица 10 сценариев

| ID | Сценарий | Алерт [monitor.mjs](../monitoring/monitor.mjs) | Ключевой инвариант / защита | Кто может действовать on-chain |
|---|---|---|---|---|
| `RB-01` | Подозрительная заявка в окне 48ч `TIMELOCK` | `LARGE_WITHDRAWAL_TIMELOCK` | Кворум гардианов отменяет до `executeAfter` | Гардианы (`cancelWithdrawal`) |
| `RB-02` | Враждебная `RecoveryInitiated` | `RECOVERY_INITIATED` | **Любой 1** активный подписант ставит вето за 7 дней | 1 активный Signer (`vetoRecovery`) |
| `RB-03` | Утрата части ключей при живом кворуме | Ручное обращение / `SIGNERS_ROTATED` | Прямая ротация `rotateSigners` кворумом (`PQCC/v1/rotate`) без 7д ожидания | Живой кворум (`rotateSigners`) / переезд |
| `RB-04` | Утрата кворума подписантов | Ручное обращение / `RECOVERY_INITIATED` | Гардианы меняют набор подписантов с замком 7 дней | Гардианы (`initiateRecovery` -> `executeRecovery`) |
| `RB-05` | Саботаж выводов гардианами | `GUARDIAN_CANCELLED` | Гардианы `immutable`; мелкие выводы идут без 48ч; миграция | Подписанты -> новый `PqVault` |
| `RB-06` | Зависший бюджет `PqPolicy` просроченной заявки | `DAILY_POLICY_NEAR_CAP` | По истечении `deadline` резерв сбрасывает любой адрес | **Любой** (`expireWithdrawal`) |
| `RB-07` | Блэклист USDC или `FeeDeferred` | `FEE_DEFERRED` / `CLAIMABLE_FEE_PENDING` | Выводы клиента не блокируются при `feeRecipient` в ЧС | `claimFee` (при снятии блока) / миграция |
| `RB-08` | Пауза Stylus-активаций или вылет из кэша ArbOS | Рост газа > 1M / revert `verify` | Доплата ставки ArbOS-кэша; превентивная активация до expiry | **Любой** (`cargo stylus cache bid`) |
| `RB-09` | Реорг L2 или цензура секвенсора | `L2_REORG_DETECTED` / `SEQUENCER_OR_RPC_STALL` | L1 Delayed Inbox (~24ч) короче `48h` / `7d`; учёт L1 finality | Партнёр / relayer через L1 Inbox |
| `RB-10` | Сбой RPC или монитора | `SEQUENCER_OR_RPC_STALL` / ошибка fetch | Автоматический failover `--rpc` + сохранение курсора | Дежурный инженер |

---

## 3. Детальные runbook-инструкции (`RB-01` – `RB-10`)

### RB-01: Подозрительная заявка в окне 48ч TIMELOCK

- **Триггер:** `CRITICAL` алерт `LARGE_WITHDRAWAL_TIMELOCK` от [monitor.mjs](../monitoring/monitor.mjs) (`WithdrawalRequested`, где `executeAfter > blockTimestamp`).
- **Немедленные проверки:**
  ```bash
  # Проверить параметры заявки #REQUEST_ID (to, asset, amount, executeAfter, cancelled)
  cast call "$VAULT" "getRequest(uint256)((address,uint64,address,uint256,uint256,uint64,uint64,uint64,bool,bool))" "$REQUEST_ID" --rpc-url "$ARB_RPC"
  ```
- **Действия по смягчению:**
  1. Немедленно связаться с казначеем/оператором клиента по out-of-band каналу (голосовой звонок / защищённый мессенджер) и подтвердить легитимность `to` и `amount`.
  2. Если заявка не подтверждена или получатель скомпрометирован: собрать кворум `guardianThreshold` через [site/vault.html](../../site/vault.html) (или офлайн-QR [site/airgap.html](../../site/airgap.html)) по домену `PQCC/v1/cancel` и вызвать `cancelWithdrawal(uint256,bytes[],bytes[])` строго до `executeAfter`.
  3. Параллельно инициировать переезд на новый `PqVault` со свежими ключами и при подозрительных подписантах оценить риск атаки на recovery (`RB-02`).
- **Критерий закрытия:** транзакция `cancelWithdrawal` подтверждена с **L1 finality (~13м48с)**, событие `WithdrawalCancelled` зафиксировано монитором.

### RB-02: Враждебная RecoveryInitiated (вето подписанта)

- **Триггер:** `CRITICAL` алерт `RECOVERY_INITIATED` при отсутствии согласованной процедуры восстановления у клиента.
- **Немедленные проверки:**
  ```bash
  cast call "$VAULT" "getRecovery(uint256)((bytes32,uint8,uint64,bool,bool))" "$RECOVERY_ID" --rpc-url "$ARB_RPC"
  ```
- **Действия по смягчению:**
  1. Уведомить всех подписантов клиента (< 15 мин): для блокировки достаточно **1 живого подписанта** из активного набора (кворум не требуется).
  2. Подписант формирует подпись по домену `PQCC/v1/recovery-veto` через [site/airgap.html](../../site/airgap.html) или [site/vault.html](../../site/vault.html) и отправляет `vetoRecovery(uint256,bytes,bytes)`.
  3. Не ждать последних часов 7-дневного окна (`RECOVERY_TIMELOCK`): отправить вето не позднее чем за 24ч до `executeAfter`. Если секвенсор не включает tx в течение 15 минут — переходить на `RB-09` (Ethereum L1 Delayed Inbox).
  4. Поскольку гардианы скомпрометированы (`immutable` в текущем контракте — см. [docs/threat-model.md](../../docs/threat-model.md)), после наложения вето **немедленно развернуть новый `PqVault`** и перевести средства по кворуму подписантов.
- **Критерий закрытия:** событие `RecoveryVetoed` финализировано в L1, средства переведены на новый `PqVault` с чистым списком гардианов.

### RB-03: Утрата части ключей при живом кворуме (2/3 сохраняется)

- **Триггер:** клиент сообщает об утере 1 из 3 (или `< N - threshold + 1`) ML-DSA-ключей или подозревает его физическую компрометацию, но живой кворум `threshold` по-прежнему доступен (либо зафиксировано внеплановое событие `SIGNERS_ROTATED`).
- **Немедленные проверки:** убедиться, что `remainingSigners >= threshold`, проверить текущий `rotationNonce()`, активные заявки (`requestCount()`) и открытые recovery (`recoveryCount()`).
- **Действия по смягчению:**
  1. Сгенерировать новый чистый ключ (или полный новый набор `newSigners`) в изолированном окружении ([site/airgap.html](../../site/airgap.html)).
  2. **Быстрый отзыв скомпрометированного ключа в текущем vault (`rotateSigners`):** собрать `threshold` подписей оставшихся живых подписантов над доменом `PQCC/v1/rotate` (с текущим `rotationNonce()`) и вызвать `rotateSigners(bytes32[],uint8,bytes[],bytes[])`. Изгнанный ключ немедленно теряет право на `requestWithdrawal`, подпись выводов и `vetoRecovery` без 7-дневной задержки и миграции баланса.
  3. Если кворум на ротацию скомпрометирован или требуется смена неизменяемых параметров (гардианов, лимитов `PqPolicy`, `feeRecipient`) — развернуть новый `PqVault` через `PqVaultFactory.createVault(...)` и вывести активы.
  4. Если скомпрометированный ключ до ротации успел открыть спам-заявки на резерв `PqPolicy`, их срок ограничен `MAX_REQUEST_TTL = 30 days`; отменить их можно гардианами или сбросить после `deadline` через `expireWithdrawal` (`RB-06`).
- **Критерий закрытия:** `SignersRotated` финализировано в L1 с новым набором подписантов (`rotationNonce` инкрементирован), либо остаток перенесён в новый `PqVault`.

### RB-04: Утрата кворума подписантов (recovery гардианами)

- **Триггер:** число доступных ключей подписантов стало меньше `threshold`; вывод средств невозможен.
- **Немедленные проверки:** проверить `recoveryCount()`, состав живых гардианов (`guardianThreshold`) и отсутствие открытых враждебных recovery.
- **Действия по смягчению:**
  1. Сгенерировать новые ключи подписантов на изолированном устройстве, вычислить `newSignersHash = keccak256(abi.encode(newSigners))`.
  2. Собрать `guardianThreshold` подписей гардианов по домену `PQCC/v1/recovery` и отправить `initiateRecovery(bytes32[],uint8,bytes[],bytes[])`.
  3. Подержать 7-дневный `RECOVERY_TIMELOCK` под непрерывным наблюдением [monitor.mjs](../monitoring/monitor.mjs), фиксируя отсутствие `RecoveryVetoed`.
  4. По достижении `executeAfter` **любой адрес** (подписанты, гардиан или relayer команды) вызывает permissionless `executeRecovery(uint256,bytes32[])`, передавая точный массив `newSigners`.
- **Ретраи:** при `RecoveryNotYetExecutable()` повторить через 30–60 секунд; при несовпадении массива `RecoveryHashMismatch()` сверить порядок `bytes32[]` с `getRecovery(id).newSignersHash`.
- **Критерий закрытия:** событие `RecoveryExecuted` подтверждено, новым кворумом выполнена тестовая операция.

### RB-05: Саботаж выводов гардианами

- **Триггер:** повторяющийся алерт `HIGH` `GUARDIAN_CANCELLED`, не санкционированный подписантами владельца.
- **Немедленные проверки:** сверить tx `WithdrawalCancelled`, проверить `limitsOf(asset)` (`txLimit`, `dailyLimit`, `largeThreshold`).
- **Действия по смягчению:**
  1. На уровне v1 массив гардианов **immutable** (гардианов нельзя поменять внутри действующего vault — см. [docs/threat-model.md](../../docs/threat-model.md)). Оператор честно сообщает об этом клиенту без обещаний «админского разблокирования».
  2. Развернуть новый `PqVault` с новым набором независимых гардианов.
  3. Заявки размером `<= largeThreshold` **не имеют 48ч тимелока** и могут быть подписаны (`requestWithdrawal`) и исполнены (`executeWithdrawal`) в тот же блок или сразу следом, минимизируя окно для `cancelWithdrawal` гардианами.
  4. Если гардианы держат в отменах крупные заявки `> largeThreshold`, дробить переезд частыми транзакциями `<= largeThreshold` с учётом `dailyLimit` / `monthlyLimit` (`PqPolicy`).
- **Критерий закрытия:** активы перенесены в новый `PqVault` с чистым набором гардианов.

### RB-06: Зависший бюджет PqPolicy просроченной заявки

- **Триггер:** `HIGH` алерт `DAILY_POLICY_NEAR_CAP` или жалобы клиента, что `ExceedsDailyLimit()` / `ExceedsMonthlyLimit()` блокирует новый вывод при том, что предыдущая заявка не была исполнена и истёк её `deadline`.
- **Немедленные проверки:**
  ```bash
  cast call "$VAULT" "requestCount()(uint256)" --rpc-url "$ARB_RPC"
  cast call "$VAULT" "getRequest(uint256)((address,uint64,address,uint256,uint256,uint64,uint64,uint64,bool,bool))" "$REQUEST_ID" --rpc-url "$ARB_RPC"
  ```
- **Действия по смягчению:**
  1. Найти незакрытые заявки (`executed == false && cancelled == false`), у которых `block.timestamp > deadline`.
  2. Вызвать **permissionless** функцию очистки (PQ-подписи не требуются, вызов доступен любому релееру):
     ```bash
     cast send "$VAULT" "expireWithdrawal(uint256)" "$REQUEST_ID" --rpc-url "$ARB_RPC" --ledger
     ```
  3. Вызов атомарно помечает заявку закрытой, публикует `WithdrawalExpired` и возвращает зарезервированный лимит в окна `PqPolicy`, если заявка относится к текущему суточному/месячному бакету.
- **Критерий закрытия:** транзакция `expireWithdrawal` подтверждена, `remaining(asset)` освободил заблокированный объём.

### RB-07: Блэклист токена USDC или ошибка FeeDeferred

- **Триггер:** `HIGH` алерт `FEE_DEFERRED` или `WARN` `CLAIMABLE_FEE_PENDING`, либо ошибка `TransferFailed()` при попытке исполнения заявки на вывод USDC.
- **Различение сценариев (по `A-1` / `A-2` / `A-3` в [docs/threat-model.md](../../docs/threat-model.md)):**
  - **Сценарий 7A (`FeeDeferred`, заблокирован `feeRecipient`):** клиентский вывод **не блокируется**; комиссия отложена в `claimableFee[asset]`. Проверить `claimableFee(asset)`. Поскольку `feeRecipient` в действующем контракте `immutable`, после разблокировки получателя (или исправления контракта-приёмника ETH) любой адрес может вызвать `claimFee(address)`, а для **новых** хранилищ сразу задаётся новый `feeRecipient`:
    ```bash
    cast send "$VAULT" "claimFee(address)" "$ASSET" --rpc-url "$ARB_RPC" --ledger
    ```
  - **Сценарий 7B (заблокирован получатель `request.to` -> `TransferFailed()`):** дождаться `deadline`, очистить заявку через `expireWithdrawal(id)` (`RB-06`), создать новую заявку на чистый адрес.
  - **Сценарий 7C (заблокирован сам контракт `PqVault` в `USDC.isBlacklisted`):** на уровне контракта обхода нет — это прямое ограничение эмитента Circle ([site/boundaries.html](../../site/boundaries.html)). Уведомить клиента (< 15 мин) с доказательством транзакции; дальнейшие действия зависят только от процедуры разблокировки у Circle, вывод остальных активов (ETH, ARB) продолжается штатно.
- **Критерий закрытия:** `FeeDeferred` диагностирован/востребован, либо клиент получил отчёт по 7B/7C.

### RB-08: Пауза Stylus-активаций или выпадение из ArbOS-кэша

- **Триггер:** всплеск стоимости `verify()` в симуляции (`estimateGas > 1.5M`, до ~62M вместо `373k–856k`), сообщения о приближении 365-дневного истечения активации WASM-программ `verifier44/65/87`, либо пауза активаций Arbitrum Security Council.
- **Немедленные проверки:** проверить `bid` и статус кэша для каждого адреса из `PqVaultFactory.verifierFor(44/65/87)`.
- **Действия по смягчению:**
  1. **Если верификатор выбит из ArbOS `CacheManager` (высокий газ):** пополнить ставку кэша (permissionless, может отправить дежурный или партнёр):
     ```bash
     cargo stylus cache bid "$VERIFIER_ADDR" "$MIN_BID_WEI" --endpoint "$ARB_RPC"
     ```
     Рекомендовать клиентам увеличить gas limit транзакции `executeWithdrawal` / `cancelWithdrawal` до момента подтверждения новой ставки кэша.
  2. **Если приближается 365-дневный program expiry:** превентивно переактивировать уже развёрнутые байткоды верификаторов не позднее чем за **45 дней** до истечения (не дожидаясь окна риска паузы Security Council).
  3. **Если Stylus-активации уже на паузе и действующий верификатор просрочен:** адрес `verifier` в `PqVault` неизменяем (`immutable`). Новые депозиты в затронутые vault остановить, для **новых** хранилищ использовать резервный Solidity-верификатор с новой фабрикой; для старых честно ждать снятия паузы Arbitrum Security Council ([site/boundaries.html](../../site/boundaries.html)).
- **Критерий закрытия:** `cache bid` принят в ArbOS и симуляция `verify` вернулась к штатному расходу `< 1M` газа.

### RB-09: Реорг L2 или цензура секвенсора

- **Триггер:** `CRITICAL` алерт `L2_REORG_DETECTED` или неспособность включить срочную защиту (`vetoRecovery` / `cancelWithdrawal`) через Arbitrum sequencer более **15 минут**.
- **Немедленные проверки:** сверить высоту блока и хеши между основным и резервным `--rpc` (`RB-10`), проверить статус включения транзакции в L1.
- **Действия по смягчению:**
  1. **При реорге L2 (до L1 finality ~13м48с):** остановить автоматическую выдачу «финально» в интерфейсах, повторно проверить `requestCount()` и `getRequest(id)`. Поскольку `id`, `nonce` и параметры вшиты в `digestFor(id)`, средства не могут уйти на постороннюю заявку; если параллельная заявка сдвинула `id`, повторно собрать подпись под новым `id`.
  2. **При цензуре/остановке секвенсора (`STALL > 120s` или дроп мемпулом >= 15 мин):** немедленно отправить транзакцию через **Ethereum L1 Delayed Inbox** (`sendL2Message` / `createRetryableTicket`). Окно принудительного включения составляет ~24 часа, что гарантированно короче `48h` (`TIMELOCK`) и `7d` (`RECOVERY_TIMELOCK`), позволяя вовремя провести `cancelWithdrawal` и `vetoRecovery`.
- **Критерий закрытия:** транзакция включена в каноническую цепочку с подтверждением **L1 finality**.

### RB-10: Сбой RPC или монитора (failover и ретраи)

- **Триггер:** алерт `SEQUENCER_OR_RPC_STALL`, `HTTP 429`/`5xx`, сетевой таймаут в логах [monitor.mjs](../monitoring/monitor.mjs) или пропуск более 2 интервалов поллинга (`> 30s`).
- **Немедленные проверки:** убедиться в живости процесса, проверить свежесть файла метрик `--metrics` и курсора `--state`, сравнить `eth_blockNumber` на основном и резервном провайдерах.
- **Действия по смягчению:**
  1. Автоматический failover уже встроен в `JsonRpcTransport`: при передаче минимум **2 независимых** `--rpc` (`arb1.arbitrum.io/rpc`, `publicnode`, выделенный платный провайдер) транспорт переключается на следующий узел без потери курсора блоков.
  2. При падении процесса перезапустить сервис с тем же `--state /var/lib/pqcc/monitor-cursor.json`: скрипт продолжит опрос со следующего сохранённого блока, не теряя события за время простоя.
  3. При недоступности webhook переключить `PQCC_ALERT_WEBHOOK` на резервный канал (см. раздел 5) и прогнать `node ops/monitoring/monitor.mjs --once` для ручной проверки хвоста событий.
- **Критерий закрытия:** `node ops/monitoring/monitor.mjs` стабильно выдаёт `blockAgeSec < 30` в двух подряд идущих опросах.

---

## 4. Шаблоны коммуникации с партнёрами

```text
[PQCC INCIDENT ACK — < 15 МИН]
Хранилище: <vault_address> | Алерт: <CODE> | Tx/Block: <tx_hash / block>
Статус: зафиксировано дежурной сменой. Ведём сверку состояния on-chain.
Напоминание: у команды PQCC нет админ-ключей и функции паузы; для отмены или
вето потребуется действие подписантов / гардианов клиента. Следующее обновление через 30 мин.
```

```text
[PQCC ACTION REQUIRED — ТРЕБУЕТСЯ ПОДПИСЬ КВОРУМА]
Хранилище: <vault_address> | Сценарий: <RB-01 / RB-02 / RB-04> | Дедлайн: <UTC_TIMESTAMP>
Требуемое действие: <cancelWithdrawal #ID / vetoRecovery #ID / initiateRecovery>
Инструмент: site/vault.html или офлайн site/airgap.html (домен <DOMAIN>).
При недоступности L2-секвенсора > 15 мин направляйте tx через Ethereum L1 Delayed Inbox.
```

```text
[PQCC RESOLVED — ИНЦИДЕНТ ЗАКРЫТ]
Хранилище: <vault_address> | Сценарий: <RB-XX> | Итоговая tx: <tx_hash> (L1 finalized)
Влияние на активы: <нет потерь / перенесено на <new_vault>>.
Post-mortem отчёт и рекомендации по политике лимитов будут направлены в течение 24 часов.
```

---

## 5. Политика ретраев и резервирования

| Операция | Базовый интервал | Стратегия ретраев / эскалации |
|---|---|---|
| JSON-RPC `eth_getLogs` / `eth_call` (`monitor.mjs`) | `15s` поллинг | Мгновенный round-robin failover по списку `--rpc` (`>= 2` независимых провайдеров) |
| Доставка webhook-алерта (`dispatchWebhook`) | Немедленно (< 5s SLA) | 2 попытки при `5xx`/таймауте (таймаут `4s`), при повторе — лог в `stderr` + резервный канал |
| Подача срочной защиты (`cancelWithdrawal` / `vetoRecovery`) | Сразу после обнаружения | Replacement tx с `+15%` maxFee каждые `60s` до `15m`; после `15m` дропа — L1 Delayed Inbox |
| Проверка L1 finality в UI и runbook | ~13м48с | Ожидание смены `safe`/`finalized` блока перед закрытием инцидента |

---

## 6. Чек-лист и журнал репетиций (Tabletop Rehearsal)

**Текущий статус:** 10 сценариев `RB-01..RB-10` и коммуникационные шаблоны подготовлены в репозитории; живая репетиция (`tabletop + testnet/devnode`) планируется совместно с пилотными партнёрами перед `Gate 0` ([dev-plan.md](../../docs/dev-plan.md), задача `11.3`).

- [ ] Проведён тестовый сбой первичного RPC (`RB-10`) с проверкой переключения `--rpc` и доставки webhook `< 60s`.
- [ ] Отработана учебная отмена заявки `48h TIMELOCK` (`RB-01`) кворумом гардианов в [site/airgap.html](../../site/airgap.html).
- [ ] Отработано учебное вето подписанта на `RecoveryInitiated` (`RB-02`) и L1-включение (`RB-09`).
- [ ] Проверен permissionless сброс истёкшей заявки через `expireWithdrawal` (`RB-06`).

| Дата | Сценарий | Участники | Измеренное время реакции | Итог / замечания |
|---|---|---|---|---|
| — | `RB-01` .. `RB-10` | Дежурный + пилот-партнёр | — | Ожидает назначения репетиции (`11.3`) |

## Связанные документы

- [ops/monitoring/README.md](../monitoring/README.md) — скрипт мониторинга событий, порогов и TVL.
- [ops/deploy/README.md](../deploy/README.md) — мультисиг-церемония деплоя и управление ключами.
- [docs/threat-model.md](../../docs/threat-model.md) — модель угроз v3.0.
- [site/boundaries.html](../../site/boundaries.html) — публичные границы защиты.
