# Gate 0 — протокол готовности к запуску (`11.4` / `12.5`)

**Статус протокола:** `OPEN` (инженерная часть v1 и ремедиация `10.1`–`10.3` закрыты в `5d47e8b` + [re-audit-delta.md](../reports/re-audit-delta.md); открыты внешние и операционные критерии: Sepolia `2.1`, ре-аудит `11.1`/`11.2`, 3 LOI `8.4`, юр-ревью `8.5`, репетиция `11.3`)
**Базовые документы:** [GOAL.md](../../GOAL.md) · [docs/dev-plan.md](../dev-plan.md) (§9.2, §9.3) · [docs/audit-package.md](../audit-package.md)

---

## 1. Финальный чеклист условий запуска (§9.2, задача `11.4`)

| # | Условие | Артефакт / проверка | Статус |
|---|---|---|---|
| 1 | Два независимых аудита с `0 critical/high` + публикация отчётов | [docs/audit-package.md](../audit-package.md) (`8.2`), [re-audit-delta.md](../reports/re-audit-delta.md) (`10.3`), `11.1` / `11.2` | `re-audit pending` (`5d47e8b` фиксы `H-01`..`I-01` смержены) |
| 2 | Верификаторы (`44/65/87`) и `PqVaultFactory` на Arbitrum One, код верифицирован | [DeployProtocol.s.sol](../../contracts/script/DeployProtocol.s.sol), [verify_deployment.mjs](../../ops/deploy/verify_deployment.mjs) (`12.1`, `12.2`) | `tooling ready` (ждёт деплоя) |
| 3 | Лимиты запуска: `$1M` на хранилище, `48h TIMELOCK`, суточный лимит `$100k/сутки` подтверждены тестом | [PqPolicy.sol](../../contracts/src/PqPolicy.sol), флаг `--cap` в [verify_deployment.mjs](../../ops/deploy/verify_deployment.mjs) (`12.3`) | `tooling ready` (подтверждается на контрольном vault) |
| 4 | Мониторинг и алерты работают (`< 1 мин` SLA) и TVL-дашборд без PII | [ops/monitoring/monitor.mjs](../../ops/monitoring/monitor.mjs), [monitor.test.mjs](../../ops/monitoring/monitor.test.mjs) (`9.2`) | `code ready` (ждёт боевого RPC) |
| 5 | Runbook (`10` сценариев), дежурство и dress rehearsal с партнёрами | [ops/runbooks/README.md](../../ops/runbooks/README.md) (`9.3`, `11.3`) | `runbooks ready` (ждёт репетиции) |
| 6 | Три LOI от дизайн-партнёров подписаны | Критерий `8.4` | `0 / 3` (`pending`) |
| 7 | Страница границ защиты опубликована и проверена юристом | [site/boundaries.html](../../site/boundaries.html) (`8.5`) | `published` (ждёт юр-ревью) |

---

## 2. Таблица критериев Gate 0 (§9.3, задача `12.5`)

| Условие [GOAL.md](../../GOAL.md) | Порог | Факт на текущий момент (16.12.2026) | Статус критерия |
|---|---|---|---|
| Верификатор на Sepolia | Задеплоен (`44`, `65`, `87`) | На Nitro devnode развёрнуты все 3 верификатора ([deployments/devnode.json](../../deployments/devnode.json)); публичный Sepolia заблокирован паузой Stylus-активаций (`2.1`) | `blocked (external)` |
| Газ `verify` | `44/65 <= 500k`, `87 <= 650k` | На devnode: `373 571` (`44`), `559 011` (`65`), `856 210` (`87`). Итоговый замер на Sepolia после снятия паузы Stylus (`2.1`) и учёт [ADR-0004](../adr/0004-ml-dsa-87-support.md) / §9.4 | `preliminary (devnode)` |
| Размер WASM | `<= 24 КБ` сжатого на сборку (CI-гейт `22 КБ`) | `19 949 / 20 468 / 20 746 Б` brotli по `size_gate.py` (гейт `22 528 Б`); цепной размер `15 763 / 16 282 / 16 428 Б` | **PASS** |
| Аудиты | `2`, `0 critical` | Находки первого цикла (`H-01`..`I-01`) исправлены в `5d47e8b`, дельта готова в [re-audit-delta.md](../reports/re-audit-delta.md); ждёт финальный ре-аудит `11.1` и публикацию отчётов `11.2` | `re-audit` |
| LOI | `3` | `0 / 3` подписанных писем о намерениях | `0 / 3` |
| Стоимость вывода | `<= $0.05` | `execute-payment` `799 892` газа на devnode после фиксов `ea01611` ([e2e-devnode.json](../../deployments/e2e-devnode.json)) — пересчёт по реальной цене газа Arbitrum на Sepolia/One (`< $0.05` при штатных условиях L2) | `preliminary (devnode)` |

---

## 3. Воспроизводимость сборки и контроль релиза (`8.1`)

- Целевой тег заморозки: `v1.0.0-rc1` (прогоняется в [.github/workflows/freeze.yml](../../.github/workflows/freeze.yml) на двух независимых раннерах `build-machine-a` и `build-machine-b`).
- Манифест, хеши и SBOM CycloneDX 1.5 формируются [ops/release/build_manifest.py](../../ops/release/build_manifest.py).
- Тестовое покрытие к моменту заморозки: `109` Foundry-тестов (`102` записи в `.gas-snapshot`, `1` deep invariant до `1 000 000` вызовов, `6` форк-тестов Arbitrum One), `>= 10^6` дифференциальных сравнений с `liboqs 0.15.0`, `wallet` + `site/tests/verify.mjs` + `verify-qr.mjs` + `ops/monitoring/monitor.test.mjs` + `ops/deploy/verify_deployment.test.mjs`.

---

## 4. Итоговое решение и подписи (`11.4` / `12.5`)

> Правило [dev-plan.md](../dev-plan.md) §9.3: если хотя бы один из 6 критериев не выполнен — **Gate 0 не закрывается**, Phase 1 не стартует.

| Поле | Значение |
|---|---|
| Итоговый статус Gate 0 | **НЕ ЗАКРЫТ (ожидает Sepolia, 2 аудита, 3 LOI)** |
| Релизный тег / commit | `v1.0.0-rc1` (после простановки тега) |
| Адрес фабрики (`Arbitrum One`) | Ожидает `12.1` (`deployments/one.json`) |
| Lead Engineer (подпись / дата) | — |
| Security Reviewer (подпись / дата) | — |
