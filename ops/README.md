# ops/

Operational material: deployment, monitoring, incident response and repository
setup. No secrets live here — keys go into a hardware wallet or CI secrets, never
into the repository.

## Contents

| Path | Purpose |
|---|---|
| `github-setup.md` | repository creation, branch protection, required secrets |
| `hosting/` | nginx and systemd configuration for the landing page |
| `runbooks/` | 10 incident response scenarios, timelock/L1 escalation & templates ([ops/runbooks/README.md](runbooks/README.md)) |
| `monitoring/` | vault event poller, `< 1 min` alert webhook & TVL metrics ([ops/monitoring/README.md](monitoring/README.md)) |
| `deploy/` | hardware-multisig ceremony, key isolation & post-deploy check ([ops/deploy/README.md](deploy/README.md), [verify_deployment.mjs](deploy/verify_deployment.mjs)) |
| `release/` | CycloneDX 1.5 SBOM & deterministic build manifest verifier ([ops/release/build_manifest.py](release/build_manifest.py)) |
| `bench/` / `ci/` / `e2e/` | QR size/error benchmarks, CI linters/gates, and Nitro devnode e2e harness |

## Rules

1. Mainnet deployment is a manual, reviewed procedure. No automatic deploys to
   Arbitrum One.
2. The deploy key is not a hot wallet key. It lives on a hardware device and is
   used only for `forge script`.
3. Every deployment record contains: commit hash, bytecode hash, constructor
   arguments, verifier addresses, timestamp.
4. Alerts must reach a human within one minute; an unmonitored deployment does
   not count as launched.
