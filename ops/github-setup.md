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
Configuration lives in `.github/dependabot.yml`.

## 6. Hash algorithm

The repository uses **SHA-256** object format, chosen on 5 December 2026.

| Property | Value |
|---|---|
| Local object format | `sha256`, checked with `git rev-parse --show-object-format` |
| Object IDs | 64 hex characters instead of 40 |
| GitHub support | public preview since 3 December 2026, not yet generally available |
| Conversion | impossible in either direction; a repository keeps its format forever |
| Cross-format operations | push and fetch between SHA-1 and SHA-256 repositories do not work |

Consequences that must not be forgotten:

1. **Every clone, mirror or fork must be created with the same format.** A plain
   `git clone` inherits the remote format, so this is only a problem when
   re-initialising by hand: use `git init --object-format=sha256`.
2. **Anything that assumes a 40-character hash breaks.** Deployment records,
   scripts and dashboards must accept 64 characters.
3. **There is no way back.** If the preview ends in a format change, the only
   remedy is a new repository and a rewritten history.
4. **Commit hashes recorded in `deployments/*.json` are permanent references.**
   After the first mainnet deployment, the format must not be revisited.

Rationale: the repository history is part of the audit trail, and SHA-1 collision
resistance is 80 bits against 128 for SHA-256. Git's own defence detects known
collision attacks but does not restore the margin. Git 3.0 is expected to default
to SHA-256, so a new repository in 2026 starts on the current standard.

### Tooling constraints, verified on 5 December 2026

| Tool | Behaviour |
|---|---|
| `git` 2.49, local | clone, fetch and push work; object IDs are 64 hex characters |
| `actions/checkout@v4` | **fails on every job**: it initialises a SHA-1 repository and the fetch dies with `mismatched algorithms: client sha1; server sha256`. Pre-initialising the workspace with `git init --object-format=sha256` does not help, because the action re-initialises its own repository |
| `actions/checkout@v7` | **works**, confirmed by a green probe run |

Consequences:

1. Every workflow must use `actions/checkout@v7` or newer. A pinned older version
   breaks the whole pipeline, and the failure message points at git, not at the
   action, which costs an hour of diagnosis.
2. Any third-party action that clones the repository itself must be tested against
   SHA-256 before adoption. Most actions receive an already checked-out workspace
   and are unaffected.
3. Local scripts that parse a commit hash must accept 64 characters. A 40-character
   assumption fails silently by truncation.


## 7. CI workflows

| Workflow | Trigger | Jobs |
|---|---|---|
| `pr.yml` | every pull request, every push to `main` | repository hygiene, documentation, Rust, wasm size gate, contracts |
| `security.yml` | pull request, push to `main`, nightly at 03:00 | secret scan, dependency policy, contract static analysis |

Jobs are conditional on the code existing: `rust` and `wasm-size` run only when
`verifier/Cargo.toml` exists, `contracts` only when `contracts/foundry.toml`
exists. This keeps the pipeline green while the repository is a skeleton, without
weakening the gate once code lands.

Two deliberate gaps, both to close before the public launch:

- actions are referenced by version tag, not by commit SHA; Dependabot will keep
  the tags current, and pinning to SHAs is required before the repository is
  presented to auditors;
- `cargo-deny` activates together with `verifier/deny.toml`, which does not exist
  yet.

## 8. Verification of this task

- [x] repository exists and `main` is pushed;
- [ ] ruleset is active; a direct push to `main` is rejected;
- [ ] the four secrets are set (values never printed);
- [ ] Dependabot alerts are on;
- [ ] `OWNER` placeholder replaced.

Until the ruleset is active, task 1.1 is not complete: the repository exists, but
the rule that protects it does not.
