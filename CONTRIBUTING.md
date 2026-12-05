# Contributing

The repository is public and the verifier is meant to be audited by people who do
not work here. Contributions are reviewed against the rules below, not against
personal preference.

## Ground rules

1. No change that moves funds without a quorum of ML-DSA signatures. This is not
   a feature flag; it is the product.
2. No administrative functions, no upgradeability, no `delegatecall` in
   contracts that hold assets.
3. Every decision that changes behavior is recorded twice: as a row in the
   decision register (columns N–Q) and, when it is expensive or irreversible, as
   an ADR in `docs/adr/`.
4. Numbers without a source are hypotheses. Gas, size and timing numbers must be
   measured and stored in `docs/benchmarks.md`.
5. No secrets, no private keys, no real client data in commits.

## Branches and commits

Branch names: `feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `chore/<topic>`.

Commit messages follow Conventional Commits:

```text
<type>(<scope>): <subject in imperative mood>

<body: why the change is needed, what it changes, what it does not>

Refs: <ADR, register ID, or dev-plan task>
```

Types: `feat`, `fix`, `docs`, `build`, `test`, `refactor`, `perf`, `chore`.
Scopes: `contracts`, `verifier`, `wallet`, `e2e`, `ops`, `site`, `docs`, `github`.

A commit should be reviewable on its own. If a change needs two unrelated
explanations, it is two commits.

## Pull requests

| Rule | Value |
|---|---|
| Approvals | 2 reviewers when the team has more than one engineer; 1 plus a green CI while it does not |
| CI | must be green, including the size gate and the gas snapshot |
| Size | no PR above 400 changed lines without a prior issue |
| Tests | new behavior comes with a test; a fixed bug comes with a regression test |
| Docs | decision register and ADR updated in the same PR |
| Secrets | CI rejects commits with keys or seed phrases |

The pull request template repeats the checklist; fill it instead of deleting it.

## Code style

- Rust: `cargo fmt`, `clippy -D warnings`;
- Solidity: `forge fmt`, 120 column limit, NatSpec on external functions;
- TypeScript: Prettier defaults, no `any` in exported types;
- Markdown: one sentence per line is not required, but keep paragraphs short.

## Reporting security issues

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
