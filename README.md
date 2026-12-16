# PQCC

Non-custodial post-quantum vault on Arbitrum One. Withdrawals are authorized by
ML-DSA (FIPS 204) signatures, verified by a Stylus contract written in Rust. Keys
stay with the client, and the team cannot move funds under any scenario.

PQCC protects **authorization**, not **settlement**: the quantum resilience of
Ethereum and Arbitrum, including the bridge and the sequencer, stays outside the
perimeter. That boundary is stated in every public document and is not negotiable
in marketing copy.

## Status

Phase 0 is in progress (last updated 15 December 2026). The v1 core works end to
end on a Nitro devnode: the three ML-DSA verifiers, the vault with spend limits,
custody fee accrual, guardian recovery and ERC-1271, the WASM signer, and the
devnode scenario through both the CLI and browser signers. Gate 0 is still open:
the two audits and three design-partner LOIs have not started, and the Sepolia
verifier deployment is blocked by the paused Stylus activations.

Rough progress, by the task list in [docs/dev-plan.md](docs/dev-plan.md) — an
internal estimate, not a certified metric:

| Area | Progress | Notes |
|---|---:|---|
| v1 engineering: contracts, verifier, signer, UI, QR, freeze, ops | ~100% | core v1 engineering, Vault UI (`5.4`), Air-Gap QR (`6.4`), reproducible build/SBOM (`8.1`), audit package (`8.2`), boundaries page (`8.5`), monitoring (`9.2`), 10 runbooks (`9.3`), deploy/verification (`9.4`), and audit fixes + re-audit delta (`10.1–10.3`) ready |
| Phase 0 / Gate 0: engineering + audit + design partners | ~76% | about 39 of 57 Phase 0 tasks closed and 9 partial; 3 of 6 Gate 0 criteria |
| Public launch | 0% | Gate 0 is open |
| Phase 1/2 and own L1 | not started | only after their gates |

| Phase | Scope | Status |
|---|---|---|
| 0 | verifier, vault, wallet, audits, design partners | in progress |
| 1 | public launch with limits, 90-day demand metrics | not started |
| 2 | M-of-N v2, policy engine, integrations | not started |
| 3 | own L1, only if Gate 2 is met | not started |

### Working now

- **Verifiers.** ML-DSA-44/65/87 on a shared Rust core, three Stylus crates,
  KAT/ACVP vectors, deterministic boundary/mutation fuzz tests (`verifier/core/tests/fuzz.rs`),
  standalone `cargo-fuzz` targets (`verifier/fuzz`), `liboqs 0.15.0` differential
  harness + Linux CI workflow (`.github/workflows/diff-liboqs.yml`, ≥10⁶ inputs passed),
  15.8–16.4 KB deployed size, measured gas 373 571 / 559 011 / 856 210 on the Nitro devnode.
- **Vault.** ETH and ERC-20 deposits, withdrawal requests with nonce and deadline,
  2/3 ML-DSA quorum, 48-hour timelock above the per-asset threshold, guardian
  cancellation, per-asset transaction/24-hour/30-day limits, pro-rata custody
  fees (`PqFee`, 0–25 bps, non-blocking), guardian recovery with a seven-day
  delay and owner veto, and ERC-1271 (`isValidSignature(bytes32,bytes)` + Safe v1.3/v1.4
  `0x20c13b0b` overload over `erc1271Digest`) tested with both local and live
  Arbitrum One Safe v1.4.1 flows. 105 Foundry tests (98 unit/regression tests in
  `contracts/.gas-snapshot`, stateful invariants in `FOUNDRY_PROFILE=deep`, and
  6 Arbitrum One fork tests for live `USDC` blacklisting, `ARB`, and `Safe v1.4.1`)
  cover the contracts.
- **Factory.** CREATE2 deployment with pinned verifier addresses and a shared
  configuration struct.
- **Wallet, Vault UI & Air-Gapped QR.** Rust/WASM signer core (`pq_zeroize`), ABI smoke test,
  e2e execution through both CLI and WASM, zero-build browser Vault console
  ([site/vault.html](site/vault.html)) with deposits, `PqPolicy` limits, `requestDigest`/quorum
  ML-DSA signing, JSON bundle collection, guardian cancel/recovery, fee claim,
  Safe ERC-1271 (`0x1626ba7e`/`0x20c13b0b`), plus offline air-gapped QR signer
  ([site/airgap.html](site/airgap.html), measured in [docs/reports/airgap-qr.md](docs/reports/airgap-qr.md))
  supporting animated Base45 frames and removable-media `.json` fallback.
- **E2E.** The devnode scenario uses the real Stylus verifier and real ML-DSA
  signatures, prepares the node the way the deploy workflow does, and runs the
  CLI and WASM signers. [Run #19](https://github.com/Denis872/PQCC/actions/runs/47695861637)
  is green.
- **Release & Audit Prep (`8.1` / `8.2` / `8.5`).** Cross-runner reproducible build workflow
  ([.github/workflows/freeze.yml](.github/workflows/freeze.yml)), CycloneDX 1.5 SBOM + contract/WASM
  hash verifier ([ops/release/build_manifest.py](ops/release/build_manifest.py)), full audit dossier with
  known limitations ([docs/audit-package.md](docs/audit-package.md)), and standalone Protection
  Boundaries page ([site/boundaries.html](site/boundaries.html)).
- **Operations & Deploy (`9.2` / `9.3` / `9.4` / `12.x`).** Real-time event monitor & TVL reporter with
  failover RPC and `< 1 min` alert SLA ([ops/monitoring/monitor.mjs](ops/monitoring/monitor.mjs)),
  10 incident runbook scenarios & partner templates ([ops/runbooks/README.md](ops/runbooks/README.md)),
  Foundry/hardware-multisig deployment ceremony ([contracts/script/DeployProtocol.s.sol](contracts/script/DeployProtocol.s.sol),
  [ops/deploy/README.md](ops/deploy/README.md)), post-deploy launch-limit verifier
  ([verify_deployment.mjs](ops/deploy/verify_deployment.mjs)), and the Gate 0 readiness protocol
  ([docs/gates/gate-0.md](docs/gates/gate-0.md)).
- **CI.** Formatting, clippy, Rust and Solidity tests, gas snapshot regression
  gate (`contracts/.gas-snapshot`, +5% limit via `ops/ci/check_gas_snapshot.py`),
  `liboqs` differential suite, security scans, and the devnode scenario;
  `cargo-stylus` is cached between runs.

### Still open

- **Verifier:** Sepolia deployment and formal remeasurement when Stylus activations return.
- **Security & Re-Audit Prep (`7.x` / `10.x`):** [internal security review](docs/reports/security-review.md)
  (0 Critical; `F-01`..`F-10` closed/mitigated in `7.5`), [threat model v3](docs/threat-model.md),
  [gas optimisation (`7.3`)](docs/reports/gas-optimization.md) (−20.3% combined withdrawal median, −15% on end-to-end withdrawal tests),
  plus remediation of audit findings `H-01`..`I-01` (`5d47e8b`: quorum `rotateSigners`, `MAX_REQUEST_TTL = 30 days`, deposit reentrancy lock, strict `parameter_set()` checks, fail-closed UI/QR ERC-1271 hardening, `zeroize`) and the re-audit delta report ([docs/reports/re-audit-delta.md](docs/reports/re-audit-delta.md)).
- **Gate 0 & Re-audit:** delta re-audit (`11.1`) and report publication (`11.2`), legal counsel review on [site/boundaries.html](site/boundaries.html) (`8.5`), three signed LOIs (`8.4`), Sepolia deploy & partner dress rehearsal (`2.1`, `11.3`), and Arbitrum One launch with `$1M` / `$100k/day` caps (`12.x`).
- **Phase 2:** M-of-N v2, policy engine, further integrations.

The critical path is no longer the contract code: it is the audits and the LOIs.
The audit queue for Stylus teams is two to four weeks, and the audit is not paid
without three LOIs.

## What it is not

- not a custodial service, not a fund, not an investment product;
- no token, presale or airdrop, and none planned before an L1;
- no yield, no promises of return;
- not a claim of full post-quantum settlement.

## Repository layout

| Path | Contents | Status |
|---|---|---|
| `contracts/` | Solidity: vault, factory, policy, fee, recovery, rotation, ERC-1271 | core contracts, `rotateSigners`, 1M-call invariants & Arbitrum fork tests, 109 tests (`102` in `.gas-snapshot`) |
| `verifier/` | ML-DSA core, three Stylus crates (44/65/87), fuzz & liboqs diff harnesses | working on devnode and diff CI; Sepolia blocked |
| `wallet/` | Rust/WASM signer core, ABI smoke test, demo page | signer working; UI (`site/vault.html`) and Air-Gap QR (`site/airgap.html`) integrated |
| `e2e/` | end-to-end reports and scenario documentation | devnode scenario working |
| `ops/` | deployment, monitoring, runbooks, release & benchmark CI scripts | CI, monitoring (`monitor.mjs`), 10 runbooks (`ops/runbooks/`), multisig deploy guide (`ops/deploy/`), QR bench (`ops/bench/measure_qr.py`) & SBOM/freeze (`ops/release/build_manifest.py`) ready |
| `docs/` | specifications, analysis, decisions, audit dossier and reports | maintained |
| `site/` | landing page, Vault console (`vault.html`), offline QR signer (`airgap.html`), boundaries (`boundaries.html`) | working |
| `build_parts/` | Python scripts that rebuild the decision register | working |

## Documents

Internal documents are written in Russian; code and public pages are in English.

| Document | Contents |
|---|---|
| [HANDOVER.md](HANDOVER.md) | current project state, remaining work, commands and pitfalls for the next AI |
| [GOAL.md](GOAL.md) | fixed objective, non-goals, protection boundaries, gates, budget |
| [CONTEXT.md](CONTEXT.md) | strategic frame, durable decisions and links; points to HANDOVER.md |
| [docs/dev-plan.md](docs/dev-plan.md) | execution plan for Phase 0–2: weeks, tasks, tests, audit, budget |
| [docs/P0-analysis.md](docs/P0-analysis.md) | feasibility, market, competitors, boundary analysis |
| [docs/client-journey.md](docs/client-journey.md) | client journey model and interview hypotheses |
| [docs/interview-kit.md](docs/interview-kit.md) | outreach letter, interview script, target fit assessment |
| [docs/adr/](docs/adr/README.md) | architecture decision records |
| [PQCC_decision_register.xlsx](PQCC_decision_register.xlsx) | 304 decisions in 23 domains |
| [docs/crypto-spec.md](docs/crypto-spec.md) | key, address and signature formats |
| [docs/threat-model.md](docs/threat-model.md) | adversaries, quantum threats, Arbitrum/Stylus countermeasures (v3) |
| [docs/toolchain.md](docs/toolchain.md) | what is installed, what is missing, why |
| [docs/reports/e2e.md](docs/reports/e2e.md) | devnode scenario, gas by stage, policy and recovery |
| [docs/audit-package.md](docs/audit-package.md) | `8.2` audit scope, test coverage, reproducibility & known limitations |
| [docs/reports/airgap-qr.md](docs/reports/airgap-qr.md) | `6.4` air-gapped QR frame/latency measurements for ML-DSA-44/65/87 |
| [docs/reports/gas-optimization.md](docs/reports/gas-optimization.md) | `7.3` contract gas optimisation results (−20.3% withdrawal median) |
| [docs/reports/security-review.md](docs/reports/security-review.md) | internal security review report (7.1) and findings tracker |
| [docs/reports/week-1.md](docs/reports/week-1.md) | verifier measurements and Gate 0 status |
| [PLAN.md](PLAN.md) | long-term L1 plan, Phase 3 and later |

## Development

The verifier is built and measured on Linux: `cargo-stylus` does not compile on
Windows, and the size and gas numbers in Gate 0 must come from the same
environment that produces the deployed bytecode. Local Windows machines are used
for contracts and crates. See [docs/toolchain.md](docs/toolchain.md).

Run the contract tests locally:

```powershell
cd contracts
forge test
```

The full devnode scenario is [.github/workflows/e2e-devnode.yml](.github/workflows/e2e-devnode.yml);
it needs Linux, Docker and the Stylus toolchain. CI caches `cargo-stylus`.

The decision register is rebuilt from data:

```powershell
python build_parts/build_decision_register.py
```

## Security

Report vulnerabilities according to [SECURITY.md](SECURITY.md). The disclosure
window is 90 days. Protection boundaries are listed in [GOAL.md](GOAL.md) and on
the landing page.

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
