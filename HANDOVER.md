# HANDOVER — состояние проекта и следующие шаги

**Обновлено:** 15 декабря 2026
**Для:** следующей модели или разработчика, который продолжает работу
**Сначала прочитать:** этот файл, [GOAL.md](GOAL.md), [docs/dev-plan.md](docs/dev-plan.md) §5,
[docs/adr/0006-vault-architecture.md](docs/adr/0006-vault-architecture.md),
[docs/reports/e2e.md](docs/reports/e2e.md).

---

## 0. Коротко

- **Продукт:** некастодиальное постквантовое хранилище на Arbitrum One. Вывод
  разрешает только кворум подписей ML-DSA (FIPS 204), проверяемых Stylus-контрактом
  на Rust. Ключи у клиента, у команды нет административного доступа.
- **Сейчас:** Phase 0 в работе. Ядро v1 работает end-to-end на Nitro devnode:
  три верификатора (ACVP, fuzz/mutation и 10⁶ diff-прогон против `liboqs`),
  vault с лимитами, комиссией `PqFee`, guardian recovery и ERC-1271,
  WASM-подписант, e2e, инвариант-тесты на ≥10⁶ вызовов, gas snapshot gate (+5%) в PR CI,
  отчёт внутреннего security-ревью ([security-review.md](docs/reports/security-review.md): 0 Critical, все `F-01`..`F-10` закрыты/смягчены в `7.5`),
  отчёт оптимизации газа ([gas-optimization.md](docs/reports/gas-optimization.md): −20.27% к медиане `request + execute` в `7.3`)
  и утверждённая [модель угроз v3](docs/threat-model.md).
- **Оценка:** v1 engineering — около **100%** (код, фиксы аудита `5d47e8b`, дельта `10.3`, UI, QR, воспроизводимая сборка, аудит-пакет и контур эксплуатации готовы), Phase 0 / Gate 0 — около **76%** (`39` закрыты, `9` в статусе partial из 57),
  публичный запуск — **0%** (Gate 0 открыт). Это оценка по задачам
  [docs/dev-plan.md](docs/dev-plan.md), не сертифицированная метрика.
- **Главный блокер:** финализация **ре-аудита** (`11.1`), **три LOI** (`8.4`),
  юр-ревью (`8.5`) и заблокированный Sepolia-деплой (пауза Stylus-активаций).
- **Следующие шаги:** прогон `freeze.yml` по релизному тегу (`8.1`), ре-аудит дельты (`11.1`) и публикация отчётов (`11.2`), юр-ревью [site/boundaries.html](site/boundaries.html) (`8.5`), репетиция runbooks с партнёрами (`11.3`), сбор 3 LOI (`8.4`) и деплой на Sepolia (`2.1`) → Arbitrum One (`12.x`).

## 1. Границы, которые нельзя нарушать

- **PQCC защищает авторизацию, а не расчёт.** Квантовая стойкость Ethereum,
  Arbitrum, моста и секвенсора вне периметра. Это написано в публичных документах
  и на лендинге; не переформулировать в маркетинге.
- **Нет владельца, pause, proxy, upgrade, delegatecall, selfdestruct.** Исправление
  ошибки — только новое хранилище; старые живут.
- **Нет токена, пресейла, airdrop, доходности, кастодиального хранения.**
  Монетизация — только комиссия за хранение по [ADR-0009](docs/adr/0009-fee-model.md).
- **Гардианы не двигают средства.** Они могут отменять заявки и инициировать
  recovery; вывод всегда требует ML-DSA-кворума.
- **Решения фиксируются в реестре и ADR**, а не только в чате. Новое необратимое
  решение — новый ADR по шаблону. «Рекомендация» в реестре не перезаписывается.

## 2. Состояние на 14 декабря 2026

На 14 декабря 2026 (момент составления) `main` = `7bf0b51`;
актуальный коммит смотри в `git log`. Последний известный зелёный e2e:
[run #19](https://github.com/Denis872/PQCC/actions/runs/47695861637) —
CLI-подписант и WASM-подписант, реальный Stylus-верификатор.

| Слой | Что уже есть | Чего ещё нет |
|---|---|---|
| Верификатор | ML-DSA-44/65/87 на общем Rust-ядре, три Stylus-крейта, KAT/ACVP, fuzz/mutation (`core/tests/fuzz.rs`), изолированные `fuzz/` и `diff-liboqs/` (прогон `diff-liboqs.yml` на Linux CI зелёный), размер 15 763 / 16 282 / 16 428 Б, газ 373 571 / 559 011 / 856 210 на devnode | Sepolia-деплой и формальный перезамер |
| Контракты | `PqVault`, `PqVaultFactory`, `PqPolicy`, `PqFee`, `IERC1271`; депозиты ETH/ERC-20 (`_locked`), авторизованный вывод 2/3 (`MAX_REQUEST_TTL = 30 days`), timelock, гардианы, `expireWithdrawal`, лимиты (per-bucket), комиссия 0–25 bps (`feeRecipient != vault`), `rotateSigners`, recovery, ERC-1271 (`0x1626ba7e` + Safe `0x20c13b0b`), инварианты (1M вызовов в `deep`), оптимизация газа `7.3`, фиксы `5d47e8b`, **Arbitrum One fork-тесты**, `contracts/.gas-snapshot` (102 теста) | — (ядро + форк + фиксы готовы) |
| Кошелёк и UI | Rust/WASM-ядро подписанта (`pq_zeroize`, zero clippy warnings), ABI-smoke, Node-обёртка `wallet/sign.mjs`, e2e через WASM; консоль vault [site/vault.html](site/vault.html) (`5.4`); офлайн air-gap подписант [site/airgap.html](site/airgap.html) и замеры QR (`6.4`: Base45 `12` кадров для `44` / `17–22` для `87` + `.json` fallback в [airgap-qr.md](docs/reports/airgap-qr.md)) | — (инженерная часть закрыта) |
| E2E | Nitro devnode с настоящим верификатором; CLI + WASM; policy и recovery; реальные ML-DSA-подписи (`devnode.sh` обновлён под `requestDigest` для `F-01`) | исполнение после timelock на цепи (Nitro не умеет двигать время) |
| CI | `pr.yml` (+ gas snapshot gate `+5%`, `wallet`, `site/tests/verify*.mjs`, `ops/monitoring/monitor.test.mjs`, `ops/deploy/verify_deployment.test.mjs`), `security.yml` (+ `verifier/deny.toml`), `e2e-devnode.yml`, `fork.yml`, `deploy-sepolia.yml`, `diff-liboqs.yml`, `freeze.yml` (`8.1` cross-runner SHA-256 + CycloneDX SBOM) | мониторинг и post-deploy check готовы, ждут боевого деплоя |
| Документы | README, GOAL, dev-plan, ADR-0001…0009, threat model v3, [audit-package.md](docs/audit-package.md) (`8.2`), [site/boundaries.html](site/boundaries.html) (`8.5`), [ops/monitoring/](ops/monitoring/README.md) (`9.2`), [ops/runbooks/](ops/runbooks/README.md) (`9.3`), [ops/deploy/](ops/deploy/README.md) (`9.4`), [gate-0.md](docs/gates/gate-0.md) (`11.4`/`12.5`), отчёты `week-1`, `e2e`, `security-review` (`7.1` + `7.5`), `re-audit-delta` (`10.3`), `gas-optimization` (`7.3`), `airgap-qr` (`6.4`) | юр-ревью, репетиция и ре-аудит |
| Gate 0 | 3 критерия из 6: размер, газ, стоимость вывода (на devnode) | Sepolia, два аудита, три LOI |

**Числа, на которые можно ссылаться:**

- `forge test`: **109 тестов** (19 policy + 34 vault + 17 recovery + 16 ERC-1271/Safe + 15 fee + 1 scenario + 1 stateful invariant + 6 Arbitrum One fork-тестов, пропускаемых без `ARBITRUM_ONE_RPC_URL`).
- E2E (devnode после `5d47e8b` / `ea01611`, `deployments/e2e-devnode.json`): `execute-payment` **799 892** газа, `cancel` **773 339**,
  `recovery-init` **815 689**, `recovery-veto` **393 249**; из них 373 571 — проверка
  ML-DSA-44, остальное — состояние хранилища. До прогрева кэша было 62.2M/62.1M.
- `PqVault` runtime **12 976 Б**, initcode **20 470 Б**; `PqVaultFactory` runtime **22 120 Б** (запас **2 456 Б** до лимита 24 576 Б).
- Оптимизация `7.3`: `test_withdraw_executes_with_quorum` `372 763` (−15.00%), `test_withdrawal_below_threshold_has_no_timelock` `361 382` (−15.41%).
- `cargo-stylus` в CI кэшируется; e2e run #19 занял 1 мин 48 с вместо 5:42.

## 3. Что реализовано и как это устроено

### 3.1 Контракты

- **`PqVault.Config`** — struct с полями `signers`, `threshold`, `guardians`,
  `guardianThreshold`, `assets`, `largeThresholds`, `txLimits`, `dailyLimits`,
  `monthlyLimits`, `feeRateBps`, `feeRecipient`. Конструктор:
  `constructor(address verifier_, Config memory config_)`.
  Struct понадобился, потому что плоские аргументы ломали сборку фабрики
  (Yul stack too deep).
- **Конструктор создаёт `PqPolicy` и `PqFee`** через `new PqPolicy(...)` и
  `new PqFee(address(this), feeRateBps, feeRecipient, assets)`; их адреса
  immutable и доступны через `vault.policy()` и `vault.fee()`.
- **`PqFee`:** pro-rata начисление `balance * feeRateBps * elapsed / (10_000 * 365 days)`
  (0–25 bps, `feeRateBps > 25` отклоняется фабрикой и конструктором `PqFee`;
  при ставке `> 0` требуется ненулевой `feeRecipient != vault`). Начисление фиксируется до
  изменения баланса при депозитах и списывается при `executeWithdrawal`: при
  нехватке свободного остатка комиссия корректирует выплату или уходит в
  `claimableFee[asset]` при отказе получателя, никогда не блокируя вывод.
- **`requestWithdrawal`** проверяет подпись одного текущего подписанта над
  `requestDigest(...)` (`DOMAIN_REQUEST`), запрещает `to == address(0)` и
  `to == address(this)`, требует `deadline > executeAfter` и `deadline <= block.timestamp + MAX_REQUEST_TTL` (`30 days`), а также вызывает
  `policy.reserve(asset, amount)`, сохраняя `(dailyStart, monthlyStart)` в заявке.
  **`cancelWithdrawal`** (кворум гардианов) и **`expireWithdrawal`**
  (permissionless после `deadline`) возвращают резерв через
  `policy.release(asset, amount, dailyStart, monthlyStart)`, откатывая только
  совпадающий активный бакет. Исполнение бюджет не возвращает (`WithdrawalExecuted(id, payout, feePaid)`).
- **`PqVaultFactory.createVault(uint8 parameterSet, bytes32 salt, PqVault.Config
  calldata config)`** — CREATE2, три закреплённых верификатора со строгой проверкой `parameter_set()` (`!ok || data.length < 32`).
- **Recovery и Rotation:** `initiateRecovery(newSigners, newThreshold, guardianPks,
  guardianSigs)`, `vetoRecovery(id, publicKey, signature)`,
  `executeRecovery(id, newSigners)` — гардианы 2/3 предлагают набор, задержка
  7 дней (`RECOVERY_TIMELOCK`), любой **текущий** подписант может наложить вето
  одной подписью, исполнение permissionless и сверяет набор по хешу.
  Прямая ротация при живом кворуме: `rotateSigners(newSigners, newThreshold, publicKeys, signatures)`
  по домену `DOMAIN_ROTATE` (`PQCC/v1/rotate`) и монотонному `rotationNonce` без 7-дневного ожидания.
  `threshold` — storage-переменная. Домены:
  `DOMAIN_RECOVERY`, `DOMAIN_RECOVERY_VETO`, `DOMAIN_ROTATE`.
- **Policy:** лимиты на транзакцию, 24 часа и 30 дней, по активам, immutable;
  окна — фиксированные bucket'ы, не rolling. Конструктор требует ненулевые
  лимиты, `txLimit <= dailyLimit / 2`, `dailyLimit <= monthlyLimit <= type(uint192).max`,
  и уникальность активов.
- **ERC-1271:** `isValidSignature(bytes32 hash, bytes signature)` (EIP-1271,
  возвращает `0x1626ba7e`) и `isValidSignature(bytes data, bytes signature)`
  (legacy Safe v1.1–v1.4 `0x20c13b0b`, хеширует `data` через `keccak256(data)`)
  проверяют кворум текущих подписантов над `erc1271Digest(hash)` (`DOMAIN_ERC1271`,
  `block.chainid`, `address(this)`, `hash`); `signature` кодируется как
  `abi.encode(bytes[] publicKeys, bytes[] signatures)`. На битом вводе,
  провале кворума или реверте верификатора возвращают `0xffffffff`, не ревертят.
- **Тесты:** `contracts/test/PqVault.t.sol` (34),
  `contracts/test/PqRecovery.t.sol` (17), `contracts/test/PqPolicy.t.sol` (19),
  `contracts/test/PqErc1271.t.sol` (16, включая интеграцию с Safe и `0x20c13b0b`),
  `contracts/test/PqFee.t.sol` (15, включая 512-битный расчёт и отказные сценарии),
  `contracts/test/Scenario.t.sol` (1 сквозной сценарий с veto и успешным recovery),
  `contracts/test/invariant/PqVaultInvariant.t.sol` + `PqVaultHandler.sol` (stateful-инварианты
  учёта балансов, комиссий `10 bps`, кворума, timelock, монотонности nonce, закрытых заявок,
  лимитов policy, `expireWithdrawal`, recovery, ERC-1271 и адверсарных атак; 256×500 по умолчанию и
  2000×500 = 1 000 000 вызовов в `FOUNDRY_PROFILE=deep`),
  `contracts/test/fork/ArbitrumFork.t.sol` (6 форк-тестов Arbitrum One: Circle USDC +
  `blacklist`/`unBlacklist`, ARB и реальный `Safe v1.4.1`; пропускаются офлайн, если не задан `ARBITRUM_ONE_RPC_URL`).

### 3.2 Верификатор и кошелёк

- `verifier/core` — no_std-ядро (с ACVP-векторами и детерминированным PRNG fuzz/mutation-набором `tests/fuzz.rs`);
  `stylus-44/65/87` — три immutable-контракта; `cli-bench` и `cli-sign` — замеры и подписи.
- `verifier/fuzz` — изолированный workspace для `cargo-fuzz` (`libFuzzer`: `verify_arbitrary`, `verify_exact_lengths`).
- `verifier/diff-liboqs` — изолированный workspace + C-shim для дифференциального сравнения `pqcc_ml_dsa` и `liboqs 0.15.0` (`≥10⁶` входов в Linux CI `.github/workflows/diff-liboqs.yml`).
- `wallet/src` — WASM-подписант; `wallet/sign.mjs` — Node-обёртка для e2e;
  `wallet/demo` — минимальная демо-страница подписи/проверки.
- `site/` — статический лендинг (`site/index.html`), консоль хранилища (`site/vault.html`, `5.4`: zero-build ES-модули, `site/wasm/pqcc_wallet.wasm`, Sandbox-симулятор + Live JSON-RPC / EIP-1193) и офлайн air-gap подписант (`site/airgap.html`, `6.4`: ISO 18004 QR + Base45 кадры `PQCC1` + fallback `.json`; тесты `site/tests/verify.mjs` и `site/tests/verify-qr.mjs`). Замеры и вывод по fallback — в [airgap-qr.md](docs/reports/airgap-qr.md).

### 3.3 E2E

`ops/e2e/devnode.sh` на Nitro devnode:

- stage 1b: `becomeChainOwner()`, `setL1PricePerUnit(0)`, регистрация
  cache manager, `cargo stylus cache bid` на верификатор;
- stage 4b: пытается `evm_increaseTime`/`evm_mine`; Nitro их не поддерживает,
  поэтому записывается `skipped: no time travel`, а путь после `vm.warp`
  покрывает Foundry-сценарий;
- stage 5b: реальный recovery-init и owner veto через настоящий верификатор;
- stage 5c: проверка `isValidSignature` по ERC-1271 (`0x1626ba7e` / `0xffffffff`)
  через настоящий верификатор;
- деплой vault идёт с `--gas-limit 100000000`: на devnode L1 base fee 50 gwei
  против 0.1 gwei L2, и 6.6–14 КБ initcode требует десятков миллионов газа
  poster-cost. **Не снижать лимит до 8M** — это уже ломало сценарий.

## 4. Что осталось — в порядке приоритета

### 4.1 До аудита (P0)

Инженерные задачи v1 (`1.x`–`7.x`, включая `5.4` UI кошелька, `6.4` air-gapped QR и Arbitrum One fork-тесты) закрыты; следующий рубеж — заморозка `8.1`, аудит-пакет `8.2` и эксплуатационные скрипты `9.2`–`9.3`.

### 4.2 Продукт (P1)

Инженерные задачи секции (`5.4` и `6.4`) закрыты. Отчёт замеров QR: [docs/reports/airgap-qr.md](docs/reports/airgap-qr.md).

### 4.3 Gate 0, аудит и запуск

| # | Задача | Статус |
|---|---|---|
| 2.1 | Деплой трёх верификаторов на Sepolia и формальный перезамер | **Заблокировано** паузой Stylus-активаций. Перед деплоем проверить сеть; devnode-числа — временные. |
| 8.4 | **Три LOI** | 0/3; без них аудит не оплачивается. Критический путь. |
| 8.3 / 11.1 | **Два аудита + контест / ре-аудит** | Первые находки (`H-01`..`I-01`) исправлены в `5d47e8b` (`10.1`–`10.2`), дельта готова в [re-audit-delta.md](docs/reports/re-audit-delta.md) (`10.3`); ждёт заключение ре-аудита `11.1` и публикацию `11.2`. |
| 8.1 | Freeze: тег `v1.0.0-rc1`, reproducible build, SBOM, хеши | Инструменты готовы (`ops/release/build_manifest.py`, `.github/workflows/freeze.yml`); ставится аннотированный тег `v1.0.0-rc1` (для финальной GPG-подписи нужен `user.signingkey`). |
| 8.2 | Audit package | Пакет [docs/audit-package.md](docs/audit-package.md) собран; ждёт 3 LOI и отправки двум фирмам. |
| 8.5 | Страница границ защиты | Опубликована [site/boundaries.html](site/boundaries.html) (линкуется с лендинга и консолей); ждёт ревью юриста. |
| 9.2 | Мониторинг, алерты, TVL-дашборд | **Сделано:** [monitor.mjs](ops/monitoring/monitor.mjs) + [monitor.test.mjs](ops/monitoring/monitor.test.mjs) (failover RPC, алерты `< 1 мин` SLA, non-PII TVL-отчёт; в `pr.yml`). Ждёт боевого RPC/деплоя. |
| 9.3 | Runbook и дежурство | **В работе (`partial`):** [ops/runbooks/README.md](ops/runbooks/README.md) (10 сценариев `RB-01..RB-10`, SLA, шаблоны). Ждёт tabletop-репетицию (`11.3`). |
| 9.4 | Deploy multisig и процедура ключей | **В работе (`partial`):** [DeployProtocol.s.sol](contracts/script/DeployProtocol.s.sol) и [ops/deploy/README.md](ops/deploy/README.md) (`2-of-3` Safe + Ledger). Ждёт подписей перед деплоем. |
| 12.x | Arbitrum One deploy, верификация кода, лимиты, Gate 0 review | Инструменты пост-деплоя ([verify_deployment.mjs](ops/deploy/verify_deployment.mjs)) и шаблон [docs/gates/gate-0.md](docs/gates/gate-0.md) готовы; запуск ждёт закрытия Sepolia, 2 аудитов и 3 LOI. |

### 4.4 Phase 2 (после запуска)

M-of-N v2 (3/5, 4/7), policy engine (allowlist получателей, лимиты по
контрагентам, календарные окна), дальнейшие интеграции. Не начинать до Gate 1.

## 5. Открытые решения владельца

Из [docs/dev-plan.md](docs/dev-plan.md) §14; без них публичный запуск и выбор тарифов при деплое стоят:

| # | Вопрос | Варианты |
|---|---|---|
| 1 | Ставка комиссии | 0.05% / 0.1% / подписка $500–2000/мес |
| 2 | Кто гардианы | юрфирма / кастодиан / партнёр-фонд |
| 3 | Получатель комиссии | юрлицо / multisig |
| 4 | Юрисдикция | Швейцария / Эстония |
| 5 | Allowlist получателей в v1 | да / нет |
| 6 | Деплой-ключи | hardware multisig / сервис |
| 7 | Старт | 8 декабря / 12 января |
| 8 | Бюджет аудита | утверждён / по факту LOI |
| 9 | Домен и почта | pqcc.xyz / другой |
| 10 | Суточный лимит вывода на старте | $100k/сутки / другой |

ADR-0009 фиксирует механизм комиссии, но **не** выбирает ставку и получателя.
W-06 в реестре остаётся в работе.

## 6. Как проверять

```powershell
# Контракты (Windows/Linux, Foundry)
cd contracts
forge test                 # 99 unit/invariant + 6 skipped fork без ARBITRUM_ONE_RPC_URL
$env:ARBITRUM_ONE_RPC_URL='https://arb1.arbitrum.io/rpc'; forge test --match-path "test/fork/*"  # 6 live Arbitrum One fork-тестов
forge snapshot --no-match-path "test/{invariant,fork}/*" --snap .gas-snapshot.current
python ../ops/ci/check_gas_snapshot.py --baseline .gas-snapshot --current .gas-snapshot.current --max-regression-pct 5.0
$env:FOUNDRY_PROFILE='deep'; forge test --match-path test/invariant/PqVaultInvariant.t.sol  # 1 000 000 вызовов
forge fmt --check
forge build --sizes

# Верификатор (Linux предпочтительно; на Windows cargo-stylus и liboqs не собираются)
cd verifier
cargo test -p pqcc-ml-dsa
cargo test -p pqcc-ml-dsa --features sign
cargo build --release --lib -p pqcc-verifier-44 --target wasm32-unknown-unknown
cargo build --release -p pqcc-sign
# Расширенный прогон fuzz (Linux / release) и diff против liboqs — в .github/workflows/diff-liboqs.yml

# Кошелёк
cd wallet
cargo build --release --target wasm32-unknown-unknown
node demo/smoke.mjs
node sign.mjs --param 44 --seed <seed> --digest <digest>
```

- Полный e2e — [.github/workflows/e2e-devnode.yml](.github/workflows/e2e-devnode.yml);
  ему нужны Linux, Docker, Nitro-образ и `cargo-stylus@0.10.10`. Локально на этой
  машине Docker Desktop Linux engine не поднимается (WSL недоступен), поэтому
  полный прогон идёт в CI, а контрактные тесты — локально.
- CI: `pr.yml` (fmt, clippy, Rust/Solidity тесты, проверки доков),
  `security.yml` (gitleaks, статический анализ контрактов),
  `e2e-devnode.yml` (два сценария: CLI и WASM), `deploy-sepolia.yml` (ручной).
- `cargo-stylus` кэшируется под ключом `cargo-stylus-0.10.10-${{ runner.os }}`;
  `taiki-e/install-action` этот пакет не поддерживает и собирает его из исходников
  на каждом прогоне — не возвращать его.

## 7. Подводные камни

1. **Foundry `vm.warp`:** `block.timestamp` считается константой в транзакции.
   Второй `vm.warp(block.timestamp + ...)` не двигает время; использовать
   `vm.warp(vm.getBlockTimestamp() + ...)`. Из-за этого когда-то «падало» месячное
   окно policy, хотя контракт был корректен.
2. **`cast call` без return-типа** печатает raw hex. Для структур указывать тип:
   `getRecovery(uint256)((bytes32,uint8,uint64,bool,bool))`,
   `getRequest(uint256)((address,uint64,address,uint256,uint256,uint64,uint64,uint64,bool,bool))`.
3. **`cast send --create`:** все опции должны идти **до** `--create` — это
   clap-подкоманда. `--json` при ошибке пишет JSON в stdout; скрипт должен
   печатать его, а не проглатывать.
4. **Nitro devnode не умеет `evm_increaseTime`/`evm_mine`.** Stage 4b пишет
   `skipped: no time travel`; не убирать эту запись и не считать путь после
   timelock покрытым на цепи. Foundry-сценарий покрывает его через `vm.warp`.
5. **Конструктор `PqVault` принимает `(address, Config)`.** Изменение Config
   затронет 22+ vault-теста, фабрику, сценарий и e2e (там tuple в
   `cast abi-encode`). Не менять порядок полей без обновления всех вызовов.
6. **`PqPolicy.release` и cross-window** — исправлено в `7.5`: заявка хранит
   `dailyStart`/`monthlyStart`, а `release` уменьшает `spent` только внутри
   того же активного бакета.
7. **Sepolia Stylus:** активации были приостановлены (сентинел 2⁶⁴−1). Перед
   деплоем проверить; Gate 0 требует Sepolia, devnode-числа — промежуточные.
8. **gitleaks:** публичный ключ devnode-аккаунта в workflow может срабатывать
   как `generic-api-key` при сканировании полной истории. Текущий `main`
   проходит, но при ложном срабатывании добавить узкий `.gitleaks.toml`
   allowlist на этот публичный ключ, а не ротировать его.
9. **Git push в этой среде:** credential helper `manager` может падать из-за
   песочницы (`sh.exe`, Win32 error 5); рабочий обход —
   `git -c credential.helper= -c credential.helper="C:/Program Files/Git/mingw64/libexec/git-core/git-credential-wincred.exe" push`.

## 8. Карта файлов

| Файл | Зачем |
|---|---|
| [GOAL.md](GOAL.md) | цель, не-цели, границы защиты, Gate 0/1/2 |
| [docs/dev-plan.md](docs/dev-plan.md) | недели 1–12, задачи, DoD, бюджет, открытые решения |
| [docs/adr/0006-vault-architecture.md](docs/adr/0006-vault-architecture.md) | архитектура vault, policy, recovery, ERC-1271 |
| [docs/adr/0009-fee-model.md](docs/adr/0009-fee-model.md) | механизм комиссии |
| [docs/threat-model.md](docs/threat-model.md) | модель угроз v3 (Arbitrum/Stylus, гардианы, USDC-блэклист, пауза Stylus, reorg) |
| [contracts/src/PqVault.sol](contracts/src/PqVault.sol) | vault, policy, fee, recovery, ERC-1271 |
| [contracts/src/interfaces/IERC1271.sol](contracts/src/interfaces/IERC1271.sol) | стандартный интерфейс ERC-1271 |
| [contracts/src/PqPolicy.sol](contracts/src/PqPolicy.sol) | лимиты и окна |
| [contracts/src/PqFee.sol](contracts/src/PqFee.sol) | pro-rata начисление комиссии (0–25 bps) |
| [contracts/src/PqVaultFactory.sol](contracts/src/PqVaultFactory.sol) | CREATE2 и Config |
| [contracts/test/PqVault.t.sol](contracts/test/PqVault.t.sol) | 32 vault-теста |
| [contracts/test/PqRecovery.t.sol](contracts/test/PqRecovery.t.sol) | 16 recovery-тестов |
| [contracts/test/PqPolicy.t.sol](contracts/test/PqPolicy.t.sol) | 19 policy-тестов, включая месячное окно и cross-window `release` |
| [contracts/test/PqErc1271.t.sol](contracts/test/PqErc1271.t.sol) | 16 тестов ERC-1271 (`0x1626ba7e` / `0x20c13b0b`) и интеграции с Safe |
| [contracts/test/PqFee.t.sol](contracts/test/PqFee.t.sol) | 14 тестов `PqFee` и неблокирующего списания |
| [contracts/test/Scenario.t.sol](contracts/test/Scenario.t.sol) | сквозной сценарий с policy, recovery, veto |
| [contracts/test/invariant/PqVaultInvariant.t.sol](contracts/test/invariant/PqVaultInvariant.t.sol) | инварианты на ≥10⁶ вызовов (`deep`-профиль) |
| [contracts/test/invariant/PqVaultHandler.sol](contracts/test/invariant/PqVaultHandler.sol) | handler + адверсарные проверки для инвариантов |
| [contracts/test/fork/ArbitrumFork.t.sol](contracts/test/fork/ArbitrumFork.t.sol) | 6 форк-тестов Arbitrum One (`USDC` blacklist, `ARB`, `Safe v1.4.1`) |
| [contracts/.gas-snapshot](contracts/.gas-snapshot) | базовый gas snapshot для 98 Foundry-тестов (`test/{invariant,fork}/*` исключены) |
| [ops/ci/check_gas_snapshot.py](ops/ci/check_gas_snapshot.py) | CI-гейт: падение при росте газа >5%, отчёт об оптимизациях |
| [verifier/core/tests/fuzz.rs](verifier/core/tests/fuzz.rs) | детерминированный PRNG fuzz, граничные длины и мутации подписей (`PQCC_FUZZ_CASES`) |
| [verifier/fuzz/Cargo.toml](verifier/fuzz/Cargo.toml) | изолированный workspace с `cargo-fuzz` (`libFuzzer`) таргетами |
| [verifier/diff-liboqs/src/main.rs](verifier/diff-liboqs/src/main.rs) | изолированный дифференциальный harness `pqcc_ml_dsa` vs `liboqs 0.15.0` |
| [.github/workflows/diff-liboqs.yml](.github/workflows/diff-liboqs.yml) | Linux CI на ≥10⁶ дифференциальных и 100k fuzz проверок |
| [ops/e2e/devnode.sh](ops/e2e/devnode.sh) | сценарий Nitro devnode |
| [.github/workflows/e2e-devnode.yml](.github/workflows/e2e-devnode.yml) | CI сценария |
| [docs/reports/e2e.md](docs/reports/e2e.md) | газ, стадии, ограничения e2e |
| [docs/reports/gas-optimization.md](docs/reports/gas-optimization.md) | отчёт оптимизации газа (`7.3`, −20.27% к медиане `request+execute`) |
| [docs/reports/security-review.md](docs/reports/security-review.md) | отчёт внутреннего security-ревью (`7.1`) и трекер находок `F-01`..`F-10` |
| [docs/reports/week-1.md](docs/reports/week-1.md) | числа верификатора и статус Gate 0 |
| [wallet/README.md](wallet/README.md) | что есть и чего нет в кошельке |
| [deployments/e2e-devnode.json](deployments/e2e-devnode.json) | последняя запись CLI-прогона |

## 9. Промпт для нового чата

```text
Рабочая папка D:\Den\PQCC. Прочитай HANDOVER.md, GOAL.md, docs/dev-plan.md,
docs/adr/0006-vault-architecture.md и docs/reports/e2e.md.

Проект: некастодиальное постквантовое хранилище на Arbitrum One
(Stylus-верификатор ML-DSA, Solidity-vault). Цель и границы — в GOAL.md:
никакого токена, кастоди, owner/pause/proxy, обещаний доходности.

Состояние на 16.12.2026: Phase 0 в работе (~76% по задачам, v1 engineering ~100%);
верификаторы (ACVP, fuzz, 10⁶ diff против liboqs, `zeroize` и `#[selector]`), vault
(вкл. `rotateSigners`, `MAX_REQUEST_TTL`, `_locked` на депозитах), policy, PqFee (0–25 bps),
recovery, ERC-1271 (+ Safe 0x20c13b0b), инварианты (1M вызовов в deep), Arbitrum One
fork-тесты (USDC/blacklist/ARB/Safe v1.4.1 + fork.yml), gas snapshot gate (+5% в pr.yml),
внутреннее ревью 7.1 + фиксы 7.5 + оптимизация газа 7.3 + ремедиация аудита `5d47e8b`
(`H-01`..`I-01`) + дельта `10.3` (docs/reports/re-audit-delta.md), threat model v3,
WASM-подписант (`pq_zeroize()` через `Zeroize`, `parse_param`, `261 712` Б), браузерная консоль
(5.4, site/vault.html), air-gapped QR (6.4, site/airgap.html + TRUSTED_ASSETS + rawHash ERC-1271),
воспроизводимая сборка/SBOM (8.1, freeze.yml + ops/release/build_manifest.py), пакет аудита
(8.2, docs/audit-package.md), страница границ защиты (8.5, site/boundaries.html), мониторинг
и TVL-дашборд (9.2, ops/monitoring/monitor.mjs), 10 runbooks (9.3, ops/runbooks/README.md),
процедура multisig-деплоя (9.4, contracts/script/DeployProtocol.s.sol + ops/deploy/README.md),
утилита post-deploy верификации лимитов (ops/deploy/verify_deployment.mjs),
шаблон протокола Gate 0 (docs/gates/gate-0.md) и e2e на Nitro (`ea01611`) готовы;
109 Foundry-тестов (102 в .gas-snapshot, 1 deep invariant, 6 fork); Gate 0 открыт (3/6),
ре-аудит (`11.1`) в работе, LOI 0/3, Sepolia заблокирован.

Следующие шаги по приоритету:
1) дождаться прогона `freeze.yml` по тегу `v1.0.0-rc1` (`8.1`) и завершить ре-аудит дельты (`11.1`) + публикацию отчётов (`11.2`);
2) юр-ревью site/boundaries.html (`8.5`), сбор 3 LOI (`8.4`), tabletop-репетиция runbooks с партнёрами (`11.3`);
3) развёртывание на Sepolia (`2.1`) при снятии паузы Stylus-активаций → Arbitrum One (`12.x`).
Тариф/получатель для PqFee (W-06) выбираются до запуска.
Не начинай Phase 2 до Gate 1.

Решения фиксируй в реестре и ADR; на каждую находку/фикс — тест.
Числа без источника — гипотеза. Не меняй публичные границы защиты.
```
