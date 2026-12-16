# ops/monitoring/ — мониторинг и алерты (`9.2`)

Скрипт [monitor.mjs](monitor.mjs) опрашивает Arbitrum JSON-RPC (с поддержкой резервного RPC-узла) каждые **15 секунд**, декодирует события [PqVault.sol](../../contracts/src/PqVault.sol) и [PqVaultFactory.sol](../../contracts/src/PqVaultFactory.sol), рассчитывает агрегированный TVL-дашборд (без PII) и отправляет алерты на webhook в пределах **< 1 минуты** от включения транзакции в блок L2.

## Наблюдаемые события и пороги алертов

| Код алерта | Серьёзность | Условие срабатывания | Рекомендуемый Runbook |
|---|---|---|---|
| `RECOVERY_INITIATED` | `CRITICAL` | Событие `RecoveryInitiated` — запущено 7-дневное окно смены подписантов | [RB-02](../runbooks/README.md#rb-02-враждебная-recoveryinitiated-вето-подписанта) / [RB-04](../runbooks/README.md#rb-04-утрата-кворума-подписантов-recovery-гардианами) |
| `SIGNERS_ROTATED` | `CRITICAL` | Событие `SignersRotated` — мгновенная смена набора подписантов кворумом (`rotateSigners`) | [RB-03](../runbooks/README.md#rb-03-утрата-части-ключей-при-живом-кворуме-23-сохраняется) |
| `LARGE_WITHDRAWAL_TIMELOCK` | `CRITICAL` | Заявка `WithdrawalRequested` выше `largeThreshold` (открыт 48ч `TIMELOCK`) | [RB-01](../runbooks/README.md#rb-01-подозрительная-заявка-в-окне-48ч-timelock) |
| `L2_REORG_DETECTED` | `CRITICAL` | Расхождение `parentHash` между соседними блоками до L1-финальности (~13м48с) | [RB-09](../runbooks/README.md#rb-09-реорг-l2-или-цензура-секвенсора) |
| `FEE_DEFERRED` | `HIGH` | Отказ `feeRecipient` принять комиссию, запись в `claimableFee` | [RB-07](../runbooks/README.md#rb-07-блэклист-токена-usdc-или-ошибка-feedeferred) |
| `GUARDIAN_CANCELLED` | `HIGH` | Отмена заявки кворумом гардианов (`WithdrawalCancelled`) | [RB-05](../runbooks/README.md#rb-05-саботаж-выводов-гардианами) |
| `DAILY_POLICY_NEAR_CAP` | `HIGH` | Исчерпание ≥ 80% 24-часового лимита `PqPolicy` по активу | [RB-06](../runbooks/README.md#rb-06-зависший-бюджет-pqpolicy-просроченной-заявки) |
| `SEQUENCER_OR_RPC_STALL` | `HIGH` | Последний блок L2 старше `120s` или отказ RPC-узла | [RB-10](../runbooks/README.md#rb-10-сбой-rpc-или-монитора-failover-и-ретраи) |

## Запуск

```bash
export PQCC_ALERT_WEBHOOK="https://hooks.example.org/services/..."
node ops/monitoring/monitor.mjs \
  --rpc https://arb1.arbitrum.io/rpc \
  --rpc https://arbitrum-one.publicnode.com \
  --factory 0xYourFactoryAddress \
  --vault 0xYourVaultAddress \
  --poll-ms 15000 \
  --state /var/lib/pqcc/monitor-cursor.json \
  --metrics /var/lib/pqcc/tvl.json
```

Тестирование модулей:

```bash
node ops/monitoring/monitor.test.mjs
```
