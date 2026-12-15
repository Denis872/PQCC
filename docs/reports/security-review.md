# Отчёт: внутреннее security-ревью v1 (задача 7.1)

**Дата:** 15.12.2026 · **Базовый коммит:** `b3c353e` · **Задача:** [docs/dev-plan.md](../dev-plan.md) §5.2, шаг `7.1`
**Итог:** критических уязвимостей кражи средств без кворума не обнаружено (**0 Critical**), однако выявлена **1 High** (permissionless-исчерпание лимитов `PqPolicy`), **3 Medium** и **6 Low/Operational** находок. Все High и Medium находки подлежат закрытию в задаче **7.5** до заморозки кода (`8.1`) и внешнего аудита (`8.3`).

---

## 1. Область и методология ревью

Ревью охватывает весь боевой периметр v1, планируемый к заморозке перед внешними аудитами:

| Компонент | Проверенные файлы | Объём |
|---|---|---|
| Контракты хранилища | [PqVault.sol](../../contracts/src/PqVault.sol), [PqPolicy.sol](../../contracts/src/PqPolicy.sol), [PqFee.sol](../../contracts/src/PqFee.sol), [PqVaultFactory.sol](../../contracts/src/PqVaultFactory.sol), [IERC1271.sol](../../contracts/src/interfaces/IERC1271.sol), [IPqVerifier.sol](../../contracts/src/interfaces/IPqVerifier.sol) | 983 строки Solidity |
| Stylus-верификаторы | [verifier/core/src/lib.rs](../../verifier/core/src/lib.rs), [stylus-44/src/lib.rs](../../verifier/stylus-44/src/lib.rs), [stylus-65/src/lib.rs](../../verifier/stylus-65/src/lib.rs), [stylus-87/src/lib.rs](../../verifier/stylus-87/src/lib.rs), зависимость `ml-dsa v0.1.2`, `stylus-sdk v0.10.10` | 413 строк Rust (+ аудит исходников `ml-dsa`) |
| Клиентский подписант | [wallet/src/lib.rs](../../wallet/src/lib.rs), [wallet/src/abi.rs](../../wallet/src/abi.rs) | 465 строк Rust |
| CI и контур безопасности | [security.yml](../../.github/workflows/security.yml), [pr.yml](../../.github/workflows/pr.yml), [slither-exclusions.json](../../contracts/slither-exclusions.json), [ops/e2e/devnode.sh](../../ops/e2e/devnode.sh) | Скрипты и конфигурации |

Методы проверки:
1. Построчный ручной аудит архитектуры, контроля доступа, арифметики, CEI/reentrancy, доменного разделения и парсинга calldata.
2. Построчная проверка зависимостей `ml-dsa v0.1.2` (`verifying.rs`, `hint.rs`, `encode.rs`, `param.rs`) и декодирования в `stylus-sdk v0.10.10`.
3. Статический анализ: `slither 0.11.6` + `ops/ci/check_slither.py`, `forge lint src/`, `cargo clippy -- -D warnings`.
4. Динамическое подтверждение критичных гипотез локальными PoC-тестами в Foundry (`forge test` на базе `b3c353e`).

### Сводка по серьёзности

| Уровень | Количество | ID | Статус |
|---|---:|---|---|
| Critical | 0 | — | — |
| High | 1 | `F-01` | open (в 7.5) |
| Medium | 3 | `F-02`, `F-03`, `F-04` | open (в 7.5) |
| Low / Informational | 6 | `F-05` .. `F-10` | open (в 7.5 / 8.1) |

---

## 2. Трекер находок (для задачи 7.5)

| ID | Уровень | Компонент | Краткое описание | Статус | Критерий закрытия (DoD для 7.5) |
|---|---|---|---|---|---|
| `F-01` | **High** | `PqVault`, `PqPolicy` | `requestWithdrawal` не авторизован; любой адрес может исчерпать лимиты `PqPolicy` и заблокировать выводы | open | Посторонний адрес не может расходовать бюджет `PqPolicy` без авторизации; PoC на DoS падает (`revert`); e2e и тесты обновлены |
| `F-02` | **Medium** | `PqPolicy`, `PqVault` | `PqPolicy.release` вычитает из текущего бакета, что позволяет обойти `dailyLimit` / `monthlyLimit` отменой старой заявки | open | Заявка хранит `dailyStart`/`monthlyStart`; `release` уменьшает только тот же активный бакет; регрессионный тест на cross-window отмену |
| `F-03` | **Medium** | `PqPolicy` | Нет проверки `monthlyLimit <= type(uint192).max` в конструкторе; `uint192(spent + amount)` молча обрезает старшие биты | open | Конструктор `PqPolicy` проверяет границы и порядок без переполнения (`monthlyLimit <= type(uint192).max`); тест на граничные лимиты |
| `F-04` | **Medium** | `PqVault` | Бюджет просроченных (`deadline`) или неисполнимых (`TransferFailed` / blacklist получателя) заявок зависает без кворума гардианов | open | Разблокировка просроченного резерва (`deadline <= block.timestamp` или отказ от резерва до исполнения) без 2/3 гардианов и проверка `executeAfter < deadline` |
| `F-05` | **Low** | `PqVault`, `PqVaultFactory`, `PqPolicy`, `PqFee` | Нет проверок дубликатов `assets`, `bytes32(0)` в ключах, `to == address(this)`, `extcodesize` в конструкторах и `_safeTransfer` | open | Явные проверки в конструкторе/фабрике (`verifier.parameter_set()`, `!isAsset[a]`, `pkHash != 0`, `to != address(this)`), явный `isAsset[ETH]` в `deposit()` |
| `F-06` | **Low** | `PqFee` | Произведение `balance * feeRateBps * elapsed` в `_pending` не защищено `mulDiv` для сверхбольших `uint256` балансов | open | Использование безопасного 512-битного `mulDiv` в `_pending` + тест на экстремально большой баланс токена |
| `F-07` | **Low** | `PqVault` | `vetoRecovery` позволяет отменять будущие несуществующие `id >= recoveryCount`; `_payFee` нарушает CEI до `claimableFee += amount` | open | Проверка `id < recoveryCount` в `vetoRecovery` и `executeRecovery`; обновление `claimableFee` / `events` по строгому CEI |
| `F-08` | **Low** | `PqVault` | Отсутствует ончейн-валидация соответствия `pkHash` длине ключа выбранной схемы при деплое/`initiateRecovery`; несогласованные ETH/ERC-20 не выводятся | open | Документировать в threat model v3 (`7.2`) и runbook; добавить проверку подписи или оффчейн preflight при смене ключей |
| `F-09` | **Low** | `wallet`, `stylus-65/87`, `PqVault` | Предупреждение `unsafe` в `wallet/src/abi.rs:41`, незануление `seed` в WASM-буфере, отсутствие `try/catch` в `isValidSignature` и опечатка описания в `stylus-65/87` | open | Починить `abi.rs:41` (`cargo clippy -- -D warnings` на `wallet`), рассмотреть zeroize `BUFFER`, поправить описания Cargo.toml и перехват revert в `isValidSignature` |
| `F-10` | **Low (CI)** | `.github/workflows` | Отсутствует `verifier/deny.toml` (`cargo-deny` в `security.yml` молча пропускается), `wallet` не проходит `clippy -D warnings` в `pr.yml` | open | Добавить `verifier/deny.toml` и включить `cargo fmt --check` + `cargo clippy -- -D warnings` для `wallet` в `pr.yml` |

---

## 3. Подтверждённые защитные механизмы (без замечаний)

В ходе ревью проверены и подтверждены следующие критичные свойства безопасности:

1. **Криптографическое ядро ([verifier/core/src/lib.rs](../../verifier/core/src/lib.rs), `ml-dsa v0.1.2`):**
   - `#![no_std]` и `#![forbid(unsafe_code)]`; подписание полностью изолировано за feature-флагом `sign` и не попадает в on-chain WASM.
   - Внутри `ml-dsa v0.1.2` декодер подписи `Signature::decode` выполняет каноническую проверку хинтов `Hint::bit_unpack` (монотонность `cuts`, ограничение `max_cut <= omega`, нулевой хвост, строгое возрастание индексов) и проверку границы `||z||_∞ < γ₁ - β` (`GAMMA1_MINUS_BETA`), исключая signature malleability и паники при декодировании `pk`/`sig`.
   - Принимается только pure FIPS 204 с контекстом `CONTEXT_VAULT = b"vault"`; неверная длина ключа/подписи отсекается до дорогих операций декодирования матрицы `A_hat` и SHAKE256.
   - Покрытие: NIST ACVP векторы, детерминированный fuzz-набор [fuzz.rs](../../verifier/core/tests/fuzz.rs) и дифференциальная сверка `10^6` входов против `liboqs 0.15.0` в [diff-liboqs.yml](../../.github/workflows/diff-liboqs.yml).
2. **Порядок проверки кворума и защита от дорогих DoS-вызовов в [PqVault.sol](../../contracts/src/PqVault.sol#L479-L495):**
   - В `_verifySignerEntry` сначала вычисляется `keccak256(pk)`, затем проверяются членство в `_signers` / `_guardians` и массив дубликатов `seen`, и только для подтверждённого уникального участника вызывается Stylus `verifier_.verify`.
   - Отдельные хеш-домены `DOMAIN_WITHDRAW`, `DOMAIN_CANCEL`, `DOMAIN_RECOVERY`, `DOMAIN_RECOVERY_VETO`, `DOMAIN_ERC1271` содержат `block.chainid` и `address(this)`, исключая кросс-доменный и кросс-чейн replay (включая интеграцию со Safe).
3. **Парсер `ERC-1271` ([PqVault.sol](../../contracts/src/PqVault.sol#L452-L525)):**
   - Ручное чтение `abi.encode(bytes[] publicKeys, bytes[] signatures)` корректно проверяет все границы смещений, длин и `count <= _signers.length`, не допуская out-of-bounds, целочисленных переполнений и `DoS` через огромный массив.
4. **Неблокирующее списание комиссии ([PqVault.sol](../../contracts/src/PqVault.sol#L244-L273), [PqFee.sol](../../contracts/src/PqFee.sol#L65-L71)):**
   - При отказе `feeRecipient` (ревертящий ETH-контракт или заблокированный адрес ERC-20) сумма переводится в `claimableFee[asset]`, а не блокирует `executeWithdrawal`. В `consume` накопленный долг ограничивается `available` и сбрасывается.
   - Переменная `_locked` и `checks-effects-interactions` над `request.executed` и `balanceOf` предотвращают повторный вывод в `executeWithdrawal` и `claimFee`.

---

## 4. Детальный разбор находок

### `F-01` [High] Неавторизованный `requestWithdrawal` позволяет любому адресу исчерпать лимиты `PqPolicy` и заблокировать выводы

- **Локация:** [contracts/src/PqVault.sol#L199-L228](../../contracts/src/PqVault.sol#L199-L228), [contracts/src/PqPolicy.sol#L102-L119](../../contracts/src/PqPolicy.sol#L102-L119).
- **Описание:** функция `requestWithdrawal(asset, to, amount, deadline)` объявлена `external` без проверки `msg.sender` или подписи подписанта. При каждом валидном вызове (`amount <= balanceOf[asset]`, `amount <= txLimit`, `deadline > block.timestamp`) она увеличивает `requestCount`, создаёт запись `_requests[id]` и сразу резервирует лимит через `policy.reserve(asset, amount)`. Освободить зарезервированный бюджет можно исключительно через `cancelWithdrawal`, требующий кворум `2/3` гардианов, причём истечение `deadline` бюджет не возвращает.
- **Сценарий атаки (подтверждён локальным PoC `test_poc_F01_unauthenticated_policy_dos`):**
  1. Любой сторонний адрес в сети Arbitrum (без ключей подписантов и гардианов) вызывает `requestWithdrawal(asset, attacker, txLimit, now + 30 days)` подряд до исчерпания `dailyLimit` (при `dailyLimit == monthlyLimit` — сразу весь месячный лимит за одну транзакцию).
  2. На следующие сутки атакующий повторяет вызовы и полностью выжигает `monthlyLimit`.
  3. Все последующие вызовы `requestWithdrawal` легитимных владельцев откатываются с `PqPolicy.LimitExceeded`. Даже после дорогой отмены гардианами (`cancelWithdrawal`, 778k+ газа на devnode) атакующий может заново занять лимит в следующем же блоке за одну дешёвую транзакцию. Попутно происходит неограниченный рост хранилища (`requestCount`).
- **Рекомендации (выбор варианта перед `7.5`):**
  - *Вариант А (рекомендуется для сохранения семантики `reserve-on-request`):* требовать при `requestWithdrawal` подпись хотя бы одного текущего подписанта (`verify(pk, sig, requestDigest(...))`, по аналогии с `vetoRecovery`), либо объединять/подтверждать заявку на старте + разрешить очистку истёкших заявок (см. `F-04`). Посторонний адрес не сможет ни создавать спам-заявки, ни тратить бюджет политики.
  - *Вариант B (без дополнительной проверки Stylus на этапе заявки):* перенести `policy.reserve(asset, amount)` из `requestWithdrawal` в `executeWithdrawal` (вместе с лимитом или авторизацией на `requestWithdrawal`, чтобы убрать state-spam). В таком варианте неавторизованные заявки вообще не трогают лимиты `PqPolicy`, однако до `executeWithdrawal` клиент сможет заранее поставить в очередь больше заявок и исполнять их лишь по мере освобождения окна (в рамках `txLimit`/`dailyLimit`/`monthlyLimit` в момент исполнения). **Внимание:** вариант А меняет ABI `requestWithdrawal`, вариант B меняет инвариант «бюджет резервируется на заявке»; оба требуют явного согласования и обновления `PqVault.t.sol` / `Scenario.t.sol` / `PqVaultInvariant` / `ops/e2e/devnode.sh`.

### `F-02` [Medium] `PqPolicy.release` списывает из текущего бакета, что позволяет обойти дневной и месячный лимиты

- **Локация:** [contracts/src/PqPolicy.sol#L125-L138](../../contracts/src/PqPolicy.sol#L125-L138), [contracts/src/PqVault.sol#L216-L226](../../contracts/src/PqVault.sol#L216-L226), [contracts/src/PqVault.sol#L285](../../contracts/src/PqVault.sol#L285).
- **Описание:** `release(asset, amount)` уменьшает текущие `daily.spent` и `monthly.spent` с насыщением нулём, не проверяя, совпадают ли текущие суточный и месячный бакеты с бакетами, в которых производилось резервирование отменяемой заявки.
- **Сценарий атаки (подтверждён локальным PoC `test_poc_F02_release_cross_window_bypass`):**
  1. В день 0 создаётся заявка #0 на `1 ETH` (при `dailyLimit = 2 ETH`).
  2. В день 1 (после прокрутки 24-часового окна) создаются и/или исполняются заявки на полные `2 ETH` нового дневного лимита (`remaining daily == 0`).
  3. Гардианы отменяют старую заявку #0 из дня 0 -> `release` обнуляет `daily.spent` **дня 1**, позволяя зарезервировать и вывести в день 1 суммарно `3 ETH > dailyLimit (2 ETH)`. То же справедливо для границы 30-дневного окна (`monthlyLimit`).
- **Рекомендация:** возвращать из `PqPolicy.reserve` метки `dailyStart` и `monthlyStart`, сохранять их в `PqVault.Request` и в `PqPolicy.release(asset, amount, dailyStart, monthlyStart)` уменьшать `daily.spent` только если `block.timestamp < uint256(dailyStart) + DAILY_WINDOW && daily.start == dailyStart` (аналогично для `monthly`).

### `F-03` [Medium] Молчаливое обрезание `uint192` в `PqPolicy.reserve` при `monthlyLimit > type(uint192).max`

- **Локация:** [contracts/src/PqPolicy.sol#L28-L31](../../contracts/src/PqPolicy.sol#L28-L31), [contracts/src/PqPolicy.sol#L88-L90](../../contracts/src/PqPolicy.sol#L88-L90), [contracts/src/PqPolicy.sol#L112-L116](../../contracts/src/PqPolicy.sol#L112-L116).
- **Описание:** поля лимитов в `Limits` имеют тип `uint256`, тогда как накопленный расход `Bucket.spent` упакован в `uint192`. Конструктор `PqPolicy` не проверяет верхнюю границу `type(uint192).max`, а в `reserve` выполняется небезопасный downcast `uint192(daily.spent + amount)` и `uint192(monthly.spent + amount)`. Дополнительно при `txLimit > type(uint256).max / 2` выражение `txLimit * 2` в конструкторе вызывает `Panic(0x11)` вместо `InvalidConfig()`.
- **Сценарий (подтверждён локальным PoC `test_poc_F03_uint192_silent_truncation`):**
  При конфиге `dailyLimit = 2^192`, `txLimit = 2^191`, `monthlyLimit = 2^193` две заявки по `2^191` проходят все проверки `<= limits.dailyLimit`, после чего `uint192(0 + 2^191 + 2^191) = uint192(2^192)` молча превращается в `0`, позволяя многократно обходить суточный и месячный лимиты.
- **Рекомендация:** в конструкторе `PqPolicy` добавить проверку `if (monthlyLimit > type(uint192).max) revert InvalidConfig();`. Поскольку `txLimit * 2 <= dailyLimit <= monthlyLimit`, это также гарантирует отсутствие переполнения в `txLimit * 2` и безопасность `uint192(...)` в `reserve`.

### `F-04` [Medium] Заморозка зарезервированного лимита при истечении `deadline` или отказе получателя без кворума гардианов

- **Локация:** [contracts/src/PqVault.sol#L208-L214](../../contracts/src/PqVault.sol#L208-L214), [contracts/src/PqVault.sol#L236-L238](../../contracts/src/PqVault.sol#L236-L238), [contracts/src/PqVault.sol#L253](../../contracts/src/PqVault.sol#L253), [contracts/src/PqVault.sol#L278-L287](../../contracts/src/PqVault.sol#L278-L287).
- **Описание:**
  1. Если получатель `request.to` внесён в blacklist USDC или является контрактом, ревертящим на приём ETH, `executeWithdrawal` всегда падает с `TransferFailed`.
  2. Если для крупной заявки передан `deadline <= block.timestamp + TIMELOCK` (`executeAfter >= deadline`), её невозможно исполнить в принципе (`NotYetExecutable`, а затем `DeadlinePassed`).
  3. Во всех случаях просроченной (`block.timestamp >= deadline`) или заблокированной заявки бюджет `PqPolicy` освобождается только при сборе `2/3` подписей гардианов через `cancelWithdrawal`. Если гардианы недоступны или медлят, клиент сам не может вернуть бюджет даже после истечения `deadline`.
- **Рекомендация:**
  1. В `requestWithdrawal` запрещать заведомо неисполнимые заявки (`if (deadline <= executeAfter) revert DeadlinePassed();`, если `amount > largeThreshold`).
  2. Добавить permissionless-закрытие просроченной заявки `expireWithdrawal(uint256 id)` при `block.timestamp >= request.deadline && !executed && !cancelled` с возвратом `policy.release` (после закрытия `F-01` и `F-02` это безопасно и не требует участия гардианов).

### `F-05` [Low] Недостающая валидация адресов, `extcodesize`, дубликатов `assets` и `bytes32(0)` при инициализации и переводах

- **Локации:** [PqVaultFactory.sol#L25-L32](../../contracts/src/PqVaultFactory.sol#L25-L32), [PqVault.sol#L137-L177](../../contracts/src/PqVault.sol#L137-L177), [PqVault.sol#L534-L553](../../contracts/src/PqVault.sol#L534-L553), [PqVault.sol#L572-L605](../../contracts/src/PqVault.sol#L572-L605).
- **Детали:**
  1. `PqVaultFactory`: конструктор не проверяет, что `verifier44/65/87` имеют код и возвращают ожидаемый `parameter_set() == 44/65/87`, а `createVault` при невалидном `config` внутри `CREATE2` маскирует ошибку `PqVault` общим `DeploymentFailed()`.
  2. `PqVault.constructor` / `_validateConfigSet` / `_validateRecoverySet`: не отвергают `bytes32(0)` в `signers` и `guardians` (мёртвый слот снижает эффективное число ключей, например 2/3 превращается в 2/2 без резерва) и не проверяют отсутствие дубликатов в `config_.assets` (молча перезаписывает `largeThreshold` и `Limits` последним вхождением).
  3. `PqVault.deposit()`: не проверяет `if (!isAsset[ETH]) revert NotAsset();` перед обновлением `balanceOf[ETH]`; отказ происходит только глубже в `fee.accrue` с ошибкой `PqFee.UnknownAsset()`.
  4. `_safeTransfer`, `_safeTransferFrom`, `_trySendFee`: при пустых `returndata` (`data.length == 0`) не проверяется `token.code.length > 0`, что на EOA-адресе даёт ложный успех; в `_safeTransfer`/`_safeTransferFrom` `data.length` между `1` и `31` вызывает неинформативный revert `abi.decode`.
  5. `executeWithdrawal`: не запрещает `request.to == address(this)`, из-за чего вывод ERC-20 на адрес самого хранилища списывает `balanceOf[token]`, но оставляет токены на балансе контракта без возможности возврата.

### `F-06` [Low] Возможное переполнение в `PqFee._pending` на экстремально больших `uint256` балансах

- **Локация:** [contracts/src/PqFee.sol#L97-L103](../../contracts/src/PqFee.sol#L97-L103).
- **Описание:** расчёт `(balance * uint256(feeRateBps) * elapsed) / (BPS_DENOMINATOR * YEAR)` при балансе токена порядка `> 2^220` и заметном `elapsed` переполнит `uint256`, вызывая реверт в `pending`, `deposit`/`depositToken` и `executeWithdrawal`. Для ETH, USDC и ARB на Arbitrum недостижимо, но нарушает универсальность инварианта `ADR-0009` для произвольных ERC-20.
- **Рекомендация:** использовать 512-битное `mulDiv(balance, uint256(feeRateBps) * elapsed, BPS_DENOMINATOR * YEAR)`.

### `F-07` [Low] `vetoRecovery` на несуществующем `id`, порядок CEI в `_payFee` и спам заявками recovery

- **Локация:** [contracts/src/PqVault.sol#L292-L346](../../contracts/src/PqVault.sol#L292-L346), [contracts/src/PqVault.sol#L563-L570](../../contracts/src/PqVault.sol#L563-L570).
- **Детали:**
  1. Подтверждено PoC `test_poc_F07_veto_future_recovery_id`: `vetoRecovery(id, pk, sig)` не проверяет `id < recoveryCount` и позволяет заранее пометить будущий `id` как `cancelled = true`, ломая следующий `initiateRecovery` (правда, только со стороны текущего подписанта). Аналогичную проверку `id < recoveryCount` стоит добавить и в `executeRecovery`.
  2. В `_payFee` инкремент `claimableFee[asset] += amount` и эмиссия `FeeCollected`/`FeeDeferred` происходят после внешнего вызова `_trySendFee` (защищено `_locked`, но отступает от строгого CEI).
  3. Гардианы 2/3 без ограничения числа активных recovery могут создавать много одновременных предложений (`initiateRecovery`), вынуждая владельца отслеживать и отклонять каждое (`veto griefing`). Рекомендуется ограничить число одновременно активных recovery (или требовать закрытия/истечения предыдущего) и мониторить `RecoveryInitiated`.

### `F-08` [Low / Operational] Риск несогласованности `pkHash` с длиной схемы при деплое/`recovery` и невозвратимости unsolicited средств

- **Локации:** [contracts/src/PqVault.sol#L137-L168, L292-L346](../../contracts/src/PqVault.sol#L137-L168), [docs/adr/0007-pkhash-storage.md](../adr/0007-pkhash-storage.md).
- **Описание:** из-за хранения только `keccak256(pk)` контракт не проверяет, что `signers`/`newSigners` соответствуют валидным ключам именно выбранной схемы ML-DSA-44/65/87. Ошибочный `pkHash` в `initiateRecovery` после 7 дней заблокирует выводы до нового recovery гардианами; а прямой перевод ERC-20 мимо `depositToken` или `selfdestruct` ETH остаётся вне `balanceOf` без функции `sweep`.
- **Рекомендация:** описать в `docs/threat-model.md` (v3, шаг `7.2`) и процедуре клиента (UI/CLI) обязательную preflight-проверку тестовой подписи или длины `pk` перед передачей `newSigners`.

### `F-09` [Low — Wallet / Stylus / ERC-1271] Предупреждение `abi.rs:41`, хранение `seed` в WASM-памяти, `isValidSignature` при сбое verifier и метаданные Cargo

- **Локации:** [wallet/src/abi.rs#L36-L46](../../wallet/src/abi.rs#L36-L46), [PqVault.sol#L352-L354, L493](../../contracts/src/PqVault.sol#L352-L354), [stylus-65/Cargo.toml#L3](../../verifier/stylus-65/Cargo.toml#L3), [stylus-87/Cargo.toml#L3](../../verifier/stylus-87/Cargo.toml#L3).
- **Детали:**
  1. При сборке `wallet` компилятор Rust 1.91.0 выдаёт предупреждение `unnecessary unsafe block` на `addr_of_mut!(BUFFER) as u32` в `wallet/src/abi.rs:41`. Также `BUFFER[0..32]` не зануляется (`zeroize`) после завершения `pq_public_key` / `pq_key_hash` / `pq_sign`, оставляя seed в линейной памяти WASM.
  2. В `PqVault._verifySignerEntry` вызов `verifier_.verify(pk, sig, digest)` при вызове из `isValidSignature` делается напрямую; при недоступном коде верификатора или нехватке газа в subcall `isValidSignature` может сделать revert вместо возврата `0xffffffff`.
  3. В `stylus-65/Cargo.toml` и `stylus-87/Cargo.toml` строка `description` ошибочно скопирована с `ML-DSA-44`.

### `F-10` [Low — CI / Supply Chain] Неактивный `cargo-deny` в `security.yml` и отсутствие `clippy`/`fmt` для `wallet` в `pr.yml`

- **Локации:** [security.yml#L28](../../.github/workflows/security.yml#L28), [pr.yml#L127-L141](../../.github/workflows/pr.yml#L127-L141).
- **Описание:** джоб `dependencies` (`cargo-deny`) в `security.yml` запускается только при наличии файла `verifier/deny.toml`, который отсутствует в репозитории; таким образом проверка лицензий, дубликатов и RustSec-адвайзори фактически отключена. Также в `pr.yml` для пакета `wallet/` выполняются `cargo test` и `cargo build`, но не запускаются `cargo fmt --check` и `cargo clippy -- -D warnings`.

---

## 5. Результаты инструментальных проверок (на базе `b3c353e` / `c060592`)

| Инструмент | Область | Результат | Примечание |
|---|---|---|---|
| `slither . --config-file slither.config.json` + `check_slither.py` | `contracts/src/` | `32 findings, 0 blocking, 3 excluded` | Исключены только известные `reentrancy-eth` (2×) и `write-after-write` (1×) на `_locked` |
| `forge lint src/` | `contracts/src/` | 0 ошибок, предупреждения по `unsafe-typecast`, `block-timestamp`, `reentrancy-events`, `calls-loop`, `arbitrary-send-eth` | Подтвердил `unsafe-typecast` в `PqPolicy.sol:115-116` (`F-03`) |
| `forge snapshot` + `check_gas_snapshot.py` | `contracts/test/` (кроме `invariant`/`fork`) | 85 tests passed, 0 failed, 0 regressed | Инварианты (1M вызовов в `deep`) ранее пройдены (`b04a9ee`) |
| Локальные PoC (`_AuditPoC.t.sol`, удалён после прогона) | `F-01`, `F-02`, `F-03`, `F-07` | 4/4 passed (`1.85ms`) | Воспроизведены DoS политики, cross-window bypass, wrap `uint192` и veto будущего `id` |
| `cargo test` (`wallet/`) | `wallet/src/` | 11 passed, 0 failed; **1 warning** (`abi.rs:41`) | Выявлена проблема `F-09` |
| `cargo test` / `clippy` / `diff-liboqs` | `verifier/` | ACVP (4/5), fuzz (3/4, 10k dev-прогон ok), `wasm32` gates ok, `10^6` `diff-liboqs` CI зелёный | Без замечаний High/Medium в ядре и Stylus-контрактах |

---

## 6. Порядок дальнейших действий

1. **7.2 — Threat model v3** ([docs/threat-model.md](../threat-model.md)): обновить модель угроз с учётом архитектуры Arbitrum One / Nitro / Stylus (угрозы гардианов, USDC blacklist, пауза Stylus-активаций, L1/L2 reorg, саботаж вывода `F-01`/`F-04`) перед закрытием находок.
2. **7.5 — Закрытие находок `F-01` .. `F-10`:** согласовать выбор между вариантом А и вариантом B для `F-01` (т.к. оба меняют интерфейс/инвариант `requestWithdrawal` и сценарии тестов/e2e), реализовать исправления и регрессионные тесты на каждую находку.
3. **7.3 — Оптимизация газа (`−10%` к выводу):** выполнять строго после закрытия `7.5` (с обновлением базового [contracts/.gas-snapshot](../../contracts/.gas-snapshot) по итогам правок безопасности), контролируя регрессии через [check_gas_snapshot.py](../../ops/ci/check_gas_snapshot.py).
