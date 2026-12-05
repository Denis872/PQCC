# PQCC

Non-custodial post-quantum vault on Arbitrum One. Withdrawals are authorized by
ML-DSA (FIPS 204) signatures, verified by a Stylus contract written in Rust. Keys
stay with the client, and the team cannot move funds under any scenario.

PQCC protects **authorization**, not **settlement**: the quantum resilience of
Ethereum and Arbitrum, including the bridge and the sequencer, stays outside the
perimeter. That boundary is stated in every public document and is not negotiable
in marketing copy.

## Status

Phase 0 has not started. The objective is fixed, the decision register is
maintained, the execution plan is written, and the toolchain is installed. There
are no contracts, no wallet and no deployment yet.

| Phase | Scope | Status |
|---|---|---|
| 0 | verifier, vault, wallet, audits, design partners | not started |
| 1 | public launch with limits, 90-day demand metrics | not started |
| 2 | M-of-N v2, policy engine, integrations | not started |
| 3 | own L1, only if Gate 2 is met | not started |

## What it is not

- not a custodial service, not a fund, not an investment product;
- no token, presale or airdrop, and none planned before an L1;
- no yield, no promises of return;
- not a claim of full post-quantum settlement.

## Repository layout

| Path | Contents | Status |
|---|---|---|
| `contracts/` | Solidity: vault, factory, policy module, fee module | not implemented |
| `verifier/` | ML-DSA core, three Stylus crates (44/65/87), benchmark CLI | not implemented |
| `wallet/` | web signer (WASM) with air-gapped QR flow | not implemented |
| `e2e/` | end-to-end scenarios against an Arbitrum fork | not implemented |
| `ops/` | deployment, monitoring, runbooks, repository setup | documentation only |
| `docs/` | specifications, analysis and decisions (Russian) | maintained |
| `site/` | static landing page prototype, no build step | working |
| `build_parts/` | Python scripts that rebuild the decision register | working |

## Documents

Internal documents are written in Russian; code and public pages are in English.

| Document | Contents |
|---|---|
| [GOAL.md](GOAL.md) | fixed objective, non-goals, protection boundaries, gates, budget |
| [CONTEXT.md](CONTEXT.md) | handover state: decisions made, open items, next actions |
| [docs/dev-plan.md](docs/dev-plan.md) | execution plan for Phase 0–2: weeks, tasks, tests, audit, budget |
| [docs/P0-analysis.md](docs/P0-analysis.md) | feasibility, market, competitors, boundary analysis |
| [docs/client-journey.md](docs/client-journey.md) | client journey model and interview hypotheses |
| [docs/interview-kit.md](docs/interview-kit.md) | outreach letter, interview script, target fit assessment |
| [docs/adr/](docs/adr/README.md) | architecture decision records |
| [PQCC_decision_register.xlsx](PQCC_decision_register.xlsx) | 304 decisions in 23 domains |
| [docs/crypto-spec.md](docs/crypto-spec.md) | key, address and signature formats |
| [docs/threat-model.md](docs/threat-model.md) | adversaries, quantum threats, countermeasures |
| [docs/toolchain.md](docs/toolchain.md) | what is installed, what is missing, why |
| [PLAN.md](PLAN.md) | long-term L1 plan, Phase 3 and later |

## Development

The verifier is built and measured on Linux: `cargo-stylus` does not compile on
Windows, and the size and gas numbers in Gate 0 must come from the same
environment that produces the deployed bytecode. Local Windows machines are used
for contracts and crates. See [docs/toolchain.md](docs/toolchain.md).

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
