# Пакет для внешнего аудита и контеста PQCC v1 (`8.2`)

**Версия контура:** `v1.0.0-rc1` (подготовка к заморозке, [freeze.yml](../.github/workflows/freeze.yml)) · **Задача:** [docs/dev-plan.md](dev-plan.md) §5.2 (`8.2`), §9.1
**Формат передачи (§9.1):** два независимых аудита (с опытом Arbitrum Stylus/Rust и Solidity) + контест на vault (Code4rena / Sherlock), при обязательном прохождении гейта [Gate-LOI `8.4`](dev-plan.md) (минимум 3 подписанных LOI до оплаты).

---

## 1. Код в скоупе аудита (`In-Scope`)

### 1.1 Смарт-контракты Solidity (`contracts/src/`, `solc 0.8.28`, `via_ir = true`, `optimizer_runs = 200`)

| Компонент | Файл | Критичная ответственность и инварианты |
|---|---|---|
| Интерфейс верификатора | [IPqVerifier.sol](../contracts/src/interfaces/IPqVerifier.sol) | Единственный вызов `verify(bytes,bytes,bytes32) -> bool` |
| Стандартный ERC-1271 | [IERC1271.sol](../contracts/src/interfaces/IERC1271.sol) | Селектор `0x1626ba7e` |
| Основное хранилище | [PqVault.sol](../contracts/src/PqVault.sol) | 1:1 учёт `balanceOf` (без shares/admin/pause/proxy), депозиты ETH и non-rebasing/non-fee-on-transfer ERC-20 с `_locked` reentrancy-guard, авторизованный `requestWithdrawal` (`requestDigest`, `MAX_REQUEST_TTL = 30 days`), 48ч `TIMELOCK` свыше `largeThreshold`, `executeWithdrawal` с `M-of-N` кворумом и дедупликацией `pkHash` по 256-битной маске (`WithdrawalExecuted(id, payout, feePaid)`), отмена гардианами `cancelWithdrawal`, `expireWithdrawal`, прямая смена подписантов кворумом `rotateSigners` (`PQCC/v1/rotate`, `rotationNonce`), 7-дневный `recovery` с вето одного текущего подписанта, `ERC-1271` (`0x1626ba7e`) + legacy Safe `0x20c13b0b` |
| Политика лимитов | [PqPolicy.sol](../contracts/src/PqPolicy.sol) | Пер-транзакционный, 24-часовой и 30-дневный лимиты по активам (`uint192`), резервирование с привязкой к `(dailyStart, monthlyStart)`, безопасный возврат `release` и `UnknownAsset()` в `spent` |
| Комиссия за хранение | [PqFee.sol](../contracts/src/PqFee.sol) | Immutable pro-rata ставка `0..25 bps`, запрет `feeRecipient == vault_`, 512-битное переполнение-безопасное деление, неблокирующее списание (`claimableFee` fallback при отказе получателя) |
| Фабрика CREATE2 | [PqVaultFactory.sol](../contracts/src/PqVaultFactory.sol) | Детерминированный деплой `PqVault`, фиксация адресов 3 верификаторов (`44/65/87`) и строгая проверка `!ok \|\| data.length < 32` на `parameter_set()` |

### 1.2 Post-Quantum Verifier & Signer (`Rust`, FIPS 204 ML-DSA)

| Компонент | Путь | Ответственность |
|---|---|---|
| Общее крипто-ядро (`no_std`) | [verifier/core/src/lib.rs](../verifier/core/src/lib.rs) | Pure FIPS 204 ML-DSA-44/65/87 (`ml-dsa 0.1.2`), контекст `"vault"`, детерминированная подпись `rnd = 0^32`, `zeroize` промежуточного `Seed`, распаковка хинтов/норм без паник |
| Контракты Arbitrum Stylus | [verifier/stylus-44](../verifier/stylus-44/src/lib.rs), [65](../verifier/stylus-65/src/lib.rs), [87](../verifier/stylus-87/src/lib.rs) | Явные `#[selector(name = ...)]` (`verify`, `parameter_set`, `public_key_len`, `signature_len`), строгая проверка длин `pk`/`sig` и лимит сжатого WASM (`< 24 KB`) |
| Клиентский WASM-подписант | [wallet/src/lib.rs](../wallet/src/lib.rs), [wallet/src/abi.rs](../wallet/src/abi.rs) | Локальная деривация `pk`, `pkHash`, подпись, проверка `u16::try_from` (`parse_param`) и `buffer().zeroize()` в `pq_zeroize()` |

### 1.3 Клиентские модули вне ончейн-доверия (поверхность фишинга)

| Компонент | Путь | Назначение в скоупе обзора |
|---|---|---|
| Консоль и EVM-кодек | [site/js/eth.js](../site/js/eth.js), [rpc.js](../site/js/rpc.js), [wasm-signer.js](../site/js/wasm-signer.js), [vault-app.js](../site/js/vault-app.js) | Вычисление доменных digest (`PQCC/v1/*`, вкл. `rotate`), строгая проверка `uint<N>`, fail-closed определение `parameter_set()`, защита от логирования/сохранения seed, вызов `pq_zeroize()` |
| Air-gap протокол и QR | [site/js/qr.js](../site/js/qr.js), [site/js/airgap-app.js](../site/js/airgap-app.js), [site/airgap.html](../site/airgap.html) | Отсутствие сети после WASM (§8 #16), запрет ERC-1271 без 32B `rawHash`, доверенный реестр `TRUSTED_ASSETS`, независимый пересчёт `digest` на офлайн-устройстве |

**Вне скоупа (`Out-of-Scope`):** маркетинговый лендинг ([site/index.html](../site/index.html)), CI/деплой/операционные скрипты в `ops/` и [DeployProtocol.s.sol](../contracts/script/DeployProtocol.s.sol) (кроме верификации хешей байткода для заморозки и пост-деплойной сверки), внутренние бенчмарки `verifier/cli-bench`, протокол [docs/gates/gate-0.md](gates/gate-0.md).

---

## 2. Спецификация, архитектура и модель угроз

| Документ | Что содержит |
|---|---|
| [GOAL.md](../GOAL.md) | Цели, не-цели, обязательные границы защиты, критерии Gate 0/1/2 |
| [docs/crypto-spec.md](crypto-spec.md) | Реестр схем FIPS 204, домены разделения `PQCC/v1/*`, детерминизм `rnd = 0^32` |
| [docs/adr/](adr/README.md) | Полный цикл ADR-0001..0009 (Stylus, no-token, ML-DSA-44/65/87, gas gate, архитектура vault, `pkHash` calldata, timelock, `PqFee`) |
| [docs/threat-model.md](threat-model.md) | Утверждённая **Threat Model v3** (STRIDE + Arbitrum/Stylus + CRQC + гардианы + USDC blacklist + реорги L1/L2) |
| [docs/reports/security-review.md](reports/security-review.md) | Внутреннее security-ревью `7.1` и верифицированное закрытие находок `F-01`..`F-10` в `7.5` |
| [docs/reports/re-audit-delta.md](reports/re-audit-delta.md) | Дельта ремедиации `10.3` по находкам аудита (`5d47e8b` `H-01`..`I-01`, `2d81af6`, `ea01611`) |
| [docs/reports/gas-optimization.md](reports/gas-optimization.md) | Оптимизация `7.3`, размеры байткода и профиль газа |
| [docs/reports/e2e.md](reports/e2e.md) | Сквозной прогон на Nitro devnode (CLI и WASM подписанты против реального Stylus) |
| [docs/reports/airgap-qr.md](reports/airgap-qr.md) | Замеры air-gapped QR (`6.4`) и обоснование `.json` fallback для `ML-DSA-87` |

---

## 3. Тестовое покрытие и воспроизводимость сборки

1. **Foundry (`contracts/` — `105` тестов):**
   - `forge test` (`99` unit/scenario + `256×500` инвариантов); `6` форк-тестов Arbitrum One в [ArbitrumFork.t.sol](../contracts/test/fork/ArbitrumFork.t.sol) (Circle `USDC` live `blacklist`/`unBlacklist`, `ARB`, `Safe v1.4.1`);
   - Deep-инварианты (`FOUNDRY_PROFILE=deep`: `2000×500 = 1 000 000` вызовов по 12 селекторам, `0` провалов) — [PqVaultInvariant.t.sol](../contracts/test/invariant/PqVaultInvariant.t.sol);
   - Газовый регрессионный гейт: [contracts/.gas-snapshot](../contracts/.gas-snapshot) (`102` записи, лимит +5%);
   - Статический анализ: `Slither 0.11.6` по [slither-exclusions.json](../contracts/slither-exclusions.json) (`0` блокирующих High/Medium, документированные исключения на `_locked` включая `reentrancy-no-eth` в `depositToken`).
2. **Rust / Stylus (`verifier/` и `wallet/`):**
   - ACVP/KAT векторы NIST, мутационный fuzz (`verifier/core/tests/fuzz.rs`), изолированные `libFuzzer`-таргеты (`verifier/fuzz/`);
   - Дифференциальное сравнение против `liboqs 0.15.0` (`.github/workflows/diff-liboqs.yml`, `≥ 10^6` входов, `0` расхождений);
   - Размер WASM: `size_gate.py` (`19 949 / 20 468 / 20 746 Б` brotli при гейте `22 528 Б`, цепной `15 763 / 16 282 / 16 428 Б`), проверка экспортов `check_wasm.py`;
   - 12 юнит-тестов `wallet` + `node wallet/demo/smoke.mjs` + `node site/tests/verify.mjs` + `node site/tests/verify-qr.mjs`.
3. **Воспроизводимая сборка и SBOM (`8.1`):**
   - Скрипт [ops/release/build_manifest.py](../ops/release/build_manifest.py) формирует CycloneDX 1.5 `sbom.cdx.json`, `CHECKSUMS.sha256` и `release-manifest.json`;
   - Workflow [.github/workflows/freeze.yml](../.github/workflows/freeze.yml) собирает код на двух независимых раннерах (`build-machine-a` и `build-machine-b` с `--remap-path-prefix`) и сверяет побитное равенство SHA-256 всех контрактов и WASM-модулей.

---

## 4. Список известных ограничений и принятых допущений (Known Limitations)

Аудиторы **не должны** тратить скоуп на повторное открытие следующих осознанных и публично задокументированных границ дизайна:

1. **Авторизация vs расчёт (settlement):** PQCC защищает постквантовой подписью только авторизацию вывода из `PqVault`. Подписи EOA-газпейеров, мост Arbitrum, секвенсор и финальность Ethereum L1 (~13м48с) остаются классическими (ECDSA/KZG) и не защищены от CRQC.
2. **Финальность и реорги L2 (~13м48с):** «мягкое» подтверждение секвенсора Arbitrum (`~0.25 с`) до публикации batch на Ethereum L1 не защищает от реорга секвенсора; мониторинг и клиенты должны различать L2-включение и L1-финальность.
3. **Отсутствие админа, паузы и апгрейдов:** контракты `PqVault`, `PqPolicy`, `PqFee`, `PqVaultFactory` и `verifier` принципиально immutable. Баг не патчится in-place; исправление — деплой новой версии.
4. **Экстремальный сговор гардианов при потере всех ключей (`ADR-0006`):** `2/3` гардианов не могут вывести средства напрямую, но могут инициировать 7-дневный `recovery`. При живом хотя бы одном подписанте сговор блокируется одним вызовом `vetoRecovery`; при **одновременной утрате 100% ключей подписантов** гардианы контролируют ротацию. Кроме того, `2/3` сговорившихся гардианов могут отменять заявки (саботаж вывода без кражи средств).
5. **Централизованные блэклисты ERC-20:** эмитенты вроде Circle (`USDC`) способны заморозить адрес `PqVault` или получателя на уровне контракта токена; подтверждено живыми форк-тестами в [ArbitrumFork.t.sol](../contracts/test/fork/ArbitrumFork.t.sol).
6. **Ограничения стандартов токенов:** токены с fee-on-transfer, rebase-механикой и hooks вроде ERC-777 отвергаются (`depositToken` проверяет точный баланс `received == amount`), а активы фиксируются в неизменяемом `isAsset` при деплое.
7. **Фиксированные окна `PqPolicy`:** `Daily` (`24h`) и `Monthly` (`30d`) считаются дискретными бакетами от `start`, а не скользящим окном; на границе смены бакета два максимума допустимы последовательно. Отмена/истечение заявки возвращает лимит только в совпадающий активный бакет.
8. **Зависимость от Arbitrum Stylus (активации и ArbOS-кэш):** на момент заморозки активации Stylus на публичной сети Sepolia были приостановлены (`2.1` перенесён на повторный замер после снятия паузы; деплой-цепочка проверена на Nitro devnode). Существующий деплой должен поддерживаться в кэше ArbOS для предсказуемой цены газа.
9. **Просроченные заявки:** `block.timestamp >= deadline` блокирует `executeWithdrawal` и требует вызова permissionless `expireWithdrawal(id)` для возврата зарезервированного лимита `PqPolicy` и закрытия заявки.
10. **Модель угроз `seed` в браузере:** хотя `pq_zeroize()` очищает линейную память WASM после каждой операции, браузерный контекст не эквивалентен аппаратному анклаву против заражённого ОС/расширения — для критичных сумм штатным является изолированный офлайн-подписант [site/airgap.html](../site/airgap.html) с переносом через QR или `.json`.

---

## 5. Чеклист перед отправкой двум аудиторам и контестом (`8.3` / `8.4`)

- [ ] Проставить и запушить подписанный тег `v1.0.0-rc1` (запустит `.github/workflows/freeze.yml`).
- [ ] Сохранить артефакт `pqcc-freeze-bundle` (`release-manifest.json`, `sbom.cdx.json`, `CHECKSUMS.sha256`).
- [ ] Проверить Gate-LOI (`8.4`): получены 3 подписанных LOI до оплаты аудита.
- [ ] Передать архив репозитория с зафиксированным хешем коммита, [audit-package.md](audit-package.md) и `pqcc-freeze-bundle` двум фирмам со Stylus-опытом + на площадку контеста (`8.3`).
