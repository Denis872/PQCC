# Отчёт-дельта для ре-аудита PQCC v1 (задача 10.3)

**Базовый коммит до ремедиации:** `8923334`
**Коммиты ремедиации и E2E:** `5d47e8b` (`security: remediate audit findings H-01 through I-01 across contracts, verifier, wallet, ui, and ops`), `2d81af6` (`fix(e2e): raise Nitro devnode deploy gas limit and anchor request deadline to chain time`), `ea01611` (`chore(e2e): record the devnode scenario run`)
**Цель:** зафиксировать полный диф, обоснование безопасности и регрессионное покрытие всех исправлений для повторной проверки аудиторами ([docs/dev-plan.md](../dev-plan.md) §5.2, задачи `10.1`–`10.3` → ре-аудит `11.1`).

---

## 1. Сводка изменений по периметрам

| Периметр | Изменённые боевые файлы | Суть усилений | Ключевые регрессионные проверки |
|---|---|---|---|
| **Smart Contracts (`contracts/src/`)** | [PqVault.sol](../../contracts/src/PqVault.sol), [PqVaultFactory.sol](../../contracts/src/PqVaultFactory.sol), [PqFee.sol](../../contracts/src/PqFee.sol), [PqPolicy.sol](../../contracts/src/PqPolicy.sol) | Прямая ротация `rotateSigners`, потолок `MAX_REQUEST_TTL = 30 days`, reentrancy-guard на `deposit`/`depositToken`, события выплаты/комиссии, строгая проверка `parameter_set()`, запрет `feeRecipient == vault_`, реверт `spent` для неизвестного актива | [PqRecovery.t.sol](../../contracts/test/PqRecovery.t.sol), [PqVault.t.sol](../../contracts/test/PqVault.t.sol), [PqFee.t.sol](../../contracts/test/PqFee.t.sol), [PqPolicy.t.sol](../../contracts/test/PqPolicy.t.sol), [contracts/.gas-snapshot](../../contracts/.gas-snapshot) |
| **Stylus & Wallet (`verifier/`, `wallet/`)** | [verifier/core/src/lib.rs](../../verifier/core/src/lib.rs), [stylus-44](../../verifier/stylus-44/src/lib.rs), [65](../../verifier/stylus-65/src/lib.rs), [87](../../verifier/stylus-87/src/lib.rs), [wallet/src/abi.rs](../../wallet/src/abi.rs), [pqcc_wallet.wasm](../../site/wasm/pqcc_wallet.wasm) | `zeroize::Zeroize` для `seed` и буфера WASM (`pq_zeroize`), явные `#[selector(name = ...)]`, защита `parse_param` от усечения `u32 -> u16` | Юнит-тесты `wallet/src/abi.rs`, [wallet/demo/smoke.mjs](../../wallet/demo/smoke.mjs) |
| **UI & Air-Gap QR (`site/js/`)** | [qr.js](../../site/js/qr.js), [airgap-app.js](../../site/js/airgap-app.js), [eth.js](../../site/js/eth.js), [rpc.js](../../site/js/rpc.js), [vault-app.js](../../site/js/vault-app.js) | Запрет слепого ERC-1271 без `rawHash` (`H-01`/`L-04`), доверенный локальный реестр токенов, fail-closed определение `parameter_set()`, проверка границ `uint<N>`, проверка всех переданных подписей кворума, учёт `MAX_REQUEST_TTL` и `rotateSigners` | [site/tests/verify.mjs](../../site/tests/verify.mjs), [site/tests/verify-qr.mjs](../../site/tests/verify-qr.mjs) |
| **Ops & E2E (`ops/`)** | [monitor.mjs](../../ops/monitoring/monitor.mjs), [verify_deployment.mjs](../../ops/deploy/verify_deployment.mjs), [devnode.sh](../../ops/e2e/devnode.sh) | Мониторинг `SignersRotated` (`SIGNERS_ROTATED`) и декодирование `WithdrawalExecuted(id, payout, feePaid)`, fallback селектора `parameterSet()`, привязка E2E-дедлайна к времени цепи | [monitor.test.mjs](../../ops/monitoring/monitor.test.mjs), [verify_deployment.test.mjs](../../ops/deploy/verify_deployment.test.mjs), [deployments/e2e-devnode.json](../../deployments/e2e-devnode.json) |

---

## 2. Детальный разбор дельты для ре-аудита

### 2.1 Контракты Solidity (`contracts/src/`)

1. **Прямая ротация подписантов кворумом — `rotateSigners` (`PqVault.sol`):**
   - **Проблема / риск:** при компрометации одного ключа `pkA` злоумышленник мог вызывать `vetoRecovery` и срывать смену набора через гардианов, вынуждая честный кворум `M-of-N` переносить все средства через новый `PqVault` в рамках дневных/месячных лимитов `PqPolicy`.
   - **Исправление:** добавлены `DOMAIN_ROTATE = keccak256("PQCC/v1/rotate")`, `rotationNonce`, `rotateDigest(uint256,bytes32[],uint8)`, событие `SignersRotated(uint256 indexed nonce, bytes32 indexed newSignersHash, uint8 newThreshold)` и внешний метод `rotateSigners(newSigners, newThreshold, publicKeys, signatures)` под кворумом текущих подписантов и защитой `_locked`.
   - **Обоснование безопасности:** не требует ожидания 7-дневного timelock (требует полный действующий кворум `threshold`, т.е. права на перевод средств уже у этого кворума), защищено от replay через монотонный `rotationNonce` и привязку к `block.chainid` + `address(this)`.
   - **Тест:** `test_quorum_rotate_signers_ejects_compromised_signer_and_prevents_veto_griefing` в [PqRecovery.t.sol](../../contracts/test/PqRecovery.t.sol) (проверены отклонение гардианов, инкремент `rotationNonce`, отказ повторной подписи и отзыв прав изгнанного ключа).

2. **Максимальный срок жизни заявки — `MAX_REQUEST_TTL = 30 days` (`PqVault.sol`):**
   - **Исправление:** в `requestWithdrawal` добавлена верхняя граница `deadline <= block.timestamp + MAX_REQUEST_TTL` (наряду с `deadline > block.timestamp`, `deadline > executeAfter` и `deadline <= type(uint48).max`).
   - **Обоснование:** исключает бессрочное «подвешивание» зарезервированного бюджета `PqPolicy` и открытых заявок в интерфейсах при опечатке или умышленной установке далёкого `deadline`.
   - **Тест:** `test_request_enforces_max_request_ttl` в [PqVault.t.sol](../../contracts/test/PqVault.t.sol); в [ops/e2e/devnode.sh](../../ops/e2e/devnode.sh) (`2d81af6`) дедлайн привязан к `cast block latest --field timestamp`.

3. **Блокировка reentrancy на `deposit()` и `depositToken()` (`PqVault.sol`):**
   - **Исправление:** `deposit()` проверяет `_locked == _LOCKED`; `depositToken()` устанавливает `_locked = _LOCKED` до внешнего `_safeTransferFrom` и `fee.accrue`, сбрасывая после расчёта `balanceOf`. В [slither-exclusions.json](../../contracts/slither-exclusions.json) добавлено документированное исключение `reentrancy-no-eth` для самого guard в `depositToken`.
   - **Тест:** `test_deposit_token_blocks_reentrant_callback` в [PqVault.t.sol](../../contracts/test/PqVault.t.sol) с `ReentrantDepositToken`.

4. **Событие исполнения вывода (`PqVault.sol`):**
   - **Исправление:** `WithdrawalExecuted(uint256 indexed id)` расширено до `WithdrawalExecuted(uint256 indexed id, uint256 payout, uint256 feePaid)`.
   - **Тест:** проверки событий в [PqFee.t.sol](../../contracts/test/PqFee.t.sol) (`test_vault_collects_10_bps_fee_on_eth_and_usdc_withdrawal` и сценарий с полным поглощением комиссией).

5. **Строгая валидация верификаторов в фабрике (`PqVaultFactory.sol`):**
   - **Исправление:** в `_validateVerifier` условие заменено на `if (!ok || data.length < 32 || abi.decode(data, (uint256)) != expectedParam) revert InvalidVerifier()`. Теперь фабрика не принимает контракты без `parameter_set()` или с укороченным возвратом `< 32` байт.
   - **Тест:** `ShortReturnVerifier` и проверки фабрики в [PqVault.t.sol](../../contracts/test/PqVault.t.sol); обновлены конструкторы `MockVerifier(uint256)` в [Mocks.sol](../../contracts/test/mocks/Mocks.sol).

6. **Конфигурация получателя комиссии и проверка `spent` (`PqFee.sol`, `PqPolicy.sol`):**
   - **Исправление:** в `PqFee` при `feeRateBps > 0` запрещено `feeRecipient == vault_` (`InvalidConfig`); в `PqPolicy.spent(address)` добавлен `if (!p.active) revert UnknownAsset()`.
   - **Тесты:** `test_rejects_vault_as_fee_recipient_when_rate_nonzero` ([PqFee.t.sol](../../contracts/test/PqFee.t.sol)) и `test_unknown_asset` ([PqPolicy.t.sol](../../contracts/test/PqPolicy.t.sol)).

### 2.2 Stylus-верификаторы и WASM-кошелёк (`verifier/`, `wallet/`)

- **Зануление `Seed` и буфера линейной памяти:** добавлена зависимость `zeroize`; в [verifier/core/src/lib.rs](../../verifier/core/src/lib.rs) (`#[cfg(feature = "sign")]`) `seed` затирается через `zeroize::Zeroize::zeroize(&mut seed)` сразу после `SigningKey::from_seed`; в [wallet/src/abi.rs](../../wallet/src/abi.rs) `pq_zeroize()` переведён с `buffer().fill(0)` на `buffer().zeroize()`, чтобы компилятор не удалил очистку памяти.
- **Проверка ширины параметра в WASM ABI:** введена функция `parse_param(u32)` через `u16::try_from`, отбрасывающая значения со старшими ненулевыми битами (например `(1 << 16) + 44`).
- **Явные EVM-селекторы Stylus:** добавлены `#[selector(name = "parameter_set")]`, `#[selector(name = "public_key_len")]` и `#[selector(name = "signature_len")]` в `stylus-44`, `stylus-65`, `stylus-87`.

### 2.3 Браузерная консоль, Air-Gap QR и Ops (`site/`, `ops/`)

- **Запрет слепой подписи ERC-1271 (`H-01` & `L-04` в `verify-qr.mjs`):** `qr.js` и `airgap-app.js` отклоняют ERC-1271 intent без 32-байтового `rawHash` и проверяют точные 20-байтовые адреса и hex-заголовки `PQCC1`. В `airgap-app.js` добавлен статический реестр `TRUSTED_ASSETS`, исключающий подмену символа/decimals через недоверенную строку QR.
- **Fail-closed клиент и строгая валидация ABI (`site/js/rpc.js`, `site/js/eth.js`, `site/js/vault-app.js`):** удалён молчаливый откат к `param = 44` при недоступном `parameter_set()`; `abiEncode` проверяет разрядность `uint<bits>`; `LiveRpcClient` сверяет фактический `rpcChainId` сети перед отправкой транзакции; `SandboxVaultEngine` проверяет **все** переданные подписи (включая хвостовые сверх кворума) и моделирует `rotateSigners` + `MAX_REQUEST_TTL`; исправлена остановка камеры при сбое валидации отсканированного QR.
- **Мониторинг и пост-деплой (`ops/`):** [monitor.mjs](../../ops/monitoring/monitor.mjs) декодирует новое событие `WithdrawalExecuted(id, payout, feePaid)` и генерирует `CRITICAL SIGNERS_ROTATED`; [verify_deployment.mjs](../../ops/deploy/verify_deployment.mjs) поддерживает как `parameter_set()`, так и fallback `parameterSet()`.

---

## 3. Обновление снимка газа и E2E (`5d47e8b` → `ea01611`)

- Обновлён базовый газовый снимок [contracts/.gas-snapshot](../../contracts/.gas-snapshot): **102** тестовых записи (включая новые регрессионные тесты `test_rejects_vault_as_fee_recipient_when_rate_nonzero`, `test_quorum_rotate_signers_ejects_compromised_signer_and_prevents_veto_griefing`, `test_request_enforces_max_request_ttl`, `test_deposit_token_blocks_reentrant_callback`).
- В коммите `ea01611` зафиксирован свежий зелёный прогон на Nitro devnode ([deployments/e2e-devnode.json](../../deployments/e2e-devnode.json)): `deposit` `50 221`, `request-payment` `509 414`, `execute-payment` `799 892`, `request-large` `492 214`, `cancel` `773 339`, `recovery-init` `815 689`, `recovery-veto` `393 249` газа.

---

## 4. Чеклист передачи на ре-аудит (`11.1`)

- [x] Все правки `5d47e8b` и `2d81af6` смержены и зафиксированы в `main`.
- [x] Регрессионные тесты добавлены в Foundry, `wallet`, `site/tests/` и `ops/`.
- [x] Синхронизированы [docs/crypto-spec.md](../crypto-spec.md), [docs/audit-package.md](../audit-package.md), [ops/monitoring/README.md](../../ops/monitoring/README.md), [ops/runbooks/README.md](../../ops/runbooks/README.md), [site/boundaries.html](../../site/boundaries.html), [gate-0.md](../gates/gate-0.md), [HANDOVER.md](../../HANDOVER.md) и [README.md](../../README.md).
- [ ] Поставлен релизный тег и завершён прогон [.github/workflows/freeze.yml](../../.github/workflows/freeze.yml) (`pqcc-freeze-bundle`).
- [ ] Получено письменное заключение аудиторов «`0 critical / 0 high`» (`11.1`) и отчёты опубликованы (`11.2`).
