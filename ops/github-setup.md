# Repository setup

One-time procedure. Everything here is done once per repository, then changed only
by an explicit decision.

## 1. Create the repository

```powershell
gh repo create pqcc --public --source=. --remote=origin --description "Non-custodial post-quantum vault on Arbitrum One"
git push -u origin main
```

Description, topics: `post-quantum`, `ml-dsa`, `stylus`, `arbitrum`, `vault`,
`non-custodial`.

## 2. Replace placeholders

| File | Placeholder | Replace with |
|---|---|---|
| `.github/ISSUE_TEMPLATE/config.yml` | `OWNER` | GitHub organization or user name |

`CODEOWNERS` is added after the organization exists and the handles are known.

## 3. Branch protection on `main`

Settings → Rules → Rulesets → New branch ruleset. Target `main`, then enable:

| Setting | Value |
|---|---|
| Restrict deletions | on |
| Block force pushes | on |
| Require a pull request before merging | on |
| Required approvals | 1 while the team has one engineer, 2 after the second hire |
| Dismiss stale approvals on new commits | on |
| Require conversation resolution | on |
| Require status checks to pass | `pr` workflow (added in task 1.2) |
| Require branches to be up to date | on |
| Require linear history | on |

The plan calls for two reviewers. That is not enforceable with a single engineer,
so the rule is one approval plus a green CI until the team grows; the exception is
recorded here, not silently dropped.

## 4. Actions and secrets

Settings → Actions → General: default workflow permissions **read-only**, allow
local actions only from verified creators.

Repository secrets:

| Secret | Used by | Notes |
|---|---|---|
| `SEPOLIA_RPC_URL` | deploy workflow | free tier of any provider |
| `SEPOLIA_DEPLOYER_KEY` | deploy workflow | testnet only, 0.2 ETH from a faucet |
| `ARBISCAN_API_KEY` | verification | Etherscan V2 key works for Arbitrum |
| `MAINNET_DEPLOYER_KEY` | mainnet environment | added only before launch, protected by an environment reviewer |

Environment `mainnet` requires a manual reviewer: no mainnet deployment happens
from a workflow without a human click.

## 5. Dependabot

Enable Dependabot alerts and security updates. Version updates: monthly for
`cargo`, `npm` and `github-actions`; weekly for security advisories only.

## 6. Verification of this task

- [ ] repository exists and `main` is pushed;
- [ ] ruleset is active; a direct push to `main` is rejected;
- [ ] the four secrets are set (values never printed);
- [ ] Dependabot alerts are on;
- [ ] `OWNER` placeholder replaced.

Until the ruleset is active, task 1.1 is not complete: the repository exists, but
the rule that protects it does not.
