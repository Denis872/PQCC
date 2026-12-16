# ops/deploy/ — церемония деплоя, deploy multisig и гигиена ключей (`9.4`)

Этот документ регламентирует безопасный деплой контрактов PQCC в Arbitrum Sepolia и Arbitrum One с использованием аппаратных кошельков, мультисига развёртывания (`2-of-3` Safe) и Foundry-скрипта [DeployProtocol.s.sol](../../contracts/script/DeployProtocol.s.sol).

## 1. Принципы и границы власти ключей

1. **Zero Admin After Deploy:** ни `deploy multisig`, ни EOA деплойера не получают никаких привилегий над развёрнутой системой. [PqVaultFactory.sol](../../contracts/src/PqVaultFactory.sol), [PqVault.sol](../../contracts/src/PqVault.sol) и Stylus-верификаторы не содержат `owner`, `pause()`, `upgradeTo()` или админ-методов ([site/boundaries.html](../../site/boundaries.html)).
2. **Аппаратные ключи для mainnet:** для Arbitrum One приватные ключи **никогда** не загружаются в переменные окружения, shell-историю, Docker или GitHub Secrets. Используются только `--ledger` / `--trezor` и Safe-транзакции.
3. **Изоляция ролей:**

| Роль | Механизм хранения | Полномочия | Ограничения |
|---|---|---|---|
| **Deploy Multisig (`2-of-3` Safe)** | 3 аппаратных кошелька (Ledger/Trezor), seed-фразы в отдельных сейфах | Развёртывание и публикация [PqVaultFactory.sol](../../contracts/src/PqVaultFactory.sol) (или через CreateX / Safe `CreateCall`) | Zero post-deploy rights над хранилищами пользователей |
| **Verifier Deployer (аппаратный / CI Sepolia)** | Sepolia: временный ключ без реальных активов; Mainnet: отдельный аппаратный signer | `cargo stylus deploy` и активация WASM `44/65/87` | Только деплой и первичная активация верификаторов |
| **Cache Relayer** | Отдельный малобюджетный кошелёк (баланс <= `0.05 ETH`) | Периодический `cargo stylus cache bid` в ArbOS `CacheManager` | Permissionless-операция; утечка угрожает лишь остатком газа |
| **Monitor / Alerts Host** | Только read-only RPC URL и `PQCC_ALERT_WEBHOOK` в secret store | Опрос событий и расчёт TVL в [monitor.mjs](../monitoring/monitor.mjs) | Никаких транзакционных или клиентских ключей |

---

## 2. Преддеплойная верификация сборки (`8.1` + `9.4`)

Перед подписанием транзакции деплоя оператор и независимый ревьюер выполняют локальную сверку:

1. Убедиться, что рабочий коммит соответствует подписанному тегу (например, `v1.0.0-rc1`) и workflow [.github/workflows/freeze.yml](../../.github/workflows/freeze.yml) прошёл с идентичными SHA-256 хешами на `ubuntu-latest` и `ubuntu-24.04-arm`.
2. Сформировать локальный манифест артефактов и сверить хеши с релизом:
   ```bash
   python ops/release/build_manifest.py --tag v1.0.0-rc1 --compare release-manifest.json
   ```
3. Проверить точные SHA-256 WASM-образов верификаторов `mldsa44`, `mldsa65`, `mldsa87` и байткода [PqVaultFactory.sol](../../contracts/src/PqVaultFactory.sol).

---

## 3. Пошаговая церемония деплоя (Arbitrum One / Sepolia)

### Шаг 1: Деплой и кэширование Stylus-верификаторов (`44`, `65`, `87`)

Развернуть три контракта Stylus (`stylus-44`, `stylus-65`, `stylus-87`) и сразу внести ставку в ArbOS `CacheManager` (без кэширования первый вызов тратит ~32M–60M газа вместо `373k / 559k / 856k`):

```bash
export ARB_RPC="https://arb1.arbitrum.io/rpc"
# После deploy каждого из трёх верификаторов:
cargo stylus cache bid "$PQCC_VERIFIER_44" 0 --endpoint "$ARB_RPC" --ledger
cargo stylus cache bid "$PQCC_VERIFIER_65" 0 --endpoint "$ARB_RPC" --ledger
cargo stylus cache bid "$PQCC_VERIFIER_87" 0 --endpoint "$ARB_RPC" --ledger
```

Перекрёстно убедиться, что каждый адрес возвращает правильный `parameter_set()`:

```bash
cast call "$PQCC_VERIFIER_44" "parameter_set()(uint8)" --rpc-url "$ARB_RPC"  # ожидается 44
cast call "$PQCC_VERIFIER_65" "parameter_set()(uint8)" --rpc-url "$ARB_RPC"  # ожидается 65
cast call "$PQCC_VERIFIER_87" "parameter_set()(uint8)" --rpc-url "$ARB_RPC"  # ожидается 87
```

### Шаг 2: Симуляция и деплой `PqVaultFactory` через `DeployProtocol.s.sol`

Скрипт [DeployProtocol.s.sol](../../contracts/script/DeployProtocol.s.sol) проверяет ненулевые адреса и непустой байткод (`code.length > 0`) до вызова `vm.startBroadcast()`, после чего сам конструктор [PqVaultFactory.sol](../../contracts/src/PqVaultFactory.sol) дополнительно проверяет `parameter_set() == 44 / 65 / 87`:

```bash
export PQCC_VERIFIER_44="0x..."
export PQCC_VERIFIER_65="0x..."
export PQCC_VERIFIER_87="0x..."

cd contracts
# 1. Локальная симуляция и генерация транзакционных артефактов (без отправки)
forge script script/DeployProtocol.s.sol:DeployProtocol --rpc-url "$ARB_RPC" --sender "$DEPLOY_SAFE"

# 2. Деплой напрямую с аппаратного кошелька (например, на тестнете/финальном шаге):
forge script script/DeployProtocol.s.sol:DeployProtocol \
  --rpc-url "$ARB_RPC" \
  --ledger \
  --broadcast \
  --verify
```

**Если деплой идёт через `2-of-3` Safe мультисиг:**
1. Подготовить `tx` с байткодом создания `PqVaultFactory(v44, v65, v87)` через Safe `CreateCall` (или перенести calldata из `contracts/broadcast/DeployProtocol.s.sol/`).
2. Двое подписантов Safe независимо сверяют `verifier44`, `verifier65`, `verifier87` в хвосте конструкторных аргументов и `commit`/байткод перед подписью на экране аппаратного кошелька.
3. После включения транзакции в блок L2 проверить, что `factory.verifierFor(44/65/87)` возвращают заданные адреса.

### Шаг 3: Post-deploy верификация, запись артефактов и запуск мониторинга

1. Проверить исходный код `PqVaultFactory` на Arbiscan (`forge verify-contract`).
2. Развернуть контрольный тестовый `PqVault` со стартовыми лимитами (`$1M` max / `$100k/day` по `12.3`) и подтвердить фабрику, `parameter_set()`, инвариант `txLimit * 2 <= dailyLimit` и потолок запуска через [verify_deployment.mjs](verify_deployment.mjs):
   ```bash
   node ops/deploy/verify_deployment.mjs \
     --rpc "$ARB_RPC" \
     --factory "$FACTORY" \
     --verifier-44 "$PQCC_VERIFIER_44" \
     --verifier-65 "$PQCC_VERIFIER_65" \
     --verifier-87 "$PQCC_VERIFIER_87" \
     --vault "$SMOKE_VAULT" \
     --cap "$USDC_ADDR:1000000000000:100000000000:1000000000000"
   ```
3. Прогнать smoke-проверку подписи через [wallet/demo/smoke.mjs](../../wallet/demo/smoke.mjs), сохранить json-запись развёртывания `deployments/<network>.json` по схеме [deployments/devnode.json](../../deployments/devnode.json) (`factory`, `constructor_args`, `verifier_hashes`, `commit`, `timestamp`) и зафиксировать итоги в [docs/gates/gate-0.md](../../docs/gates/gate-0.md).
4. Немедленно запустить [monitor.mjs](../monitoring/monitor.mjs) для отслеживания фабрики и первых хранилищ с SLA `< 1 мин`, сверив алертинг с [ops/runbooks/README.md](../runbooks/README.md).

---

## 4. Чек-лист готовности и подписи (`Sign-off`)

- [ ] Проверены адреса и `parameter_set()` для `44`, `65`, `87`.
- [ ] Проверен `build_manifest.py --compare` и подписан release-тег.
- [ ] Все три верификатора помещены в ArbOS-кэш (`cargo stylus cache bid`).
- [ ] Проведён сухой прогон `forge script script/DeployProtocol.s.sol:DeployProtocol`.
- [ ] Запущен [monitor.mjs](../monitoring/monitor.mjs) и проверена доставка тестового webhook.

| Роль | Ответственный | Сеть / Commit | Дата | Статус / Подпись |
|---|---|---|---|---|
| **Lead Engineer** | — | Arbitrum Sepolia / One | — | Ожидает разблокировки Stylus (Sepolia) и аудитов (One) |
| **Security Reviewer** | — | Arbitrum Sepolia / One | — | Ожидает закрытия `8.3` (2 аудита) и финального тега |
