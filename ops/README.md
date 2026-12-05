# ops/

Operational material: deployment, monitoring, incident response and repository
setup. No secrets live here — keys go into a hardware wallet or CI secrets, never
into the repository.

## Contents

| Path | Purpose |
|---|---|
| `github-setup.md` | repository creation, branch protection, required secrets |
| `hosting/` | nginx and systemd configuration for the landing page |
| `runbooks/` | incident, pause, communication — planned, week 9 |
| `monitoring/` | alerts on vault events and TVL — planned, week 9 |
| `deploy/` | deployment procedures per network — planned, week 2 |

## Rules

1. Mainnet deployment is a manual, reviewed procedure. No automatic deploys to
   Arbitrum One.
2. The deploy key is not a hot wallet key. It lives on a hardware device and is
   used only for `forge script`.
3. Every deployment record contains: commit hash, bytecode hash, constructor
   arguments, verifier addresses, timestamp.
4. Alerts must reach a human within one minute; an unmonitored deployment does
   not count as launched.
