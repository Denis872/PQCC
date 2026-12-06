# Contracts

`PqVault` holds assets and moves them only on a quorum of ML-DSA signatures verified
by an immutable Stylus contract. `PqVaultFactory` deploys vaults with CREATE2 and pins
one verifier per parameter set. There is no owner, no pause and no upgrade path.

## Running

```bash
forge build --sizes
forge fmt --check
forge test
```

Solidity 0.8.28 with the IR pipeline enabled: without it the factory reports
"stack too deep" while encoding the creation code and seven constructor arguments.

## forge-std is vendored, not a submodule

`lib/forge-std` is a copy of forge-std **v1.17.0** (commit `f3dae6e6`), with `src/`
and the licences kept and the upstream tests and scripts removed.

The reason is object-format incompatibility, not preference. This repository uses
SHA-256 object ids; forge-std is a SHA-1 repository. Git recorded the submodule
pointer as `f3dae6e6…000000000000000000000000` — a 64-hex id that exists nowhere —
and every checkout failed with:

```
couldn't find remote ref f3dae6e6ee381f25eb6a246f7da9b85c91a68219000000000000000000000000
```

Vendoring removes the pointer from the equation and makes the dependency a plain
blob tree that cannot drift. To update it, copy a new release into `lib/forge-std`,
keep `src/` and the licences, and state the version and commit here.

## Scope of this version

Implemented: deposits (native and allowlisted ERC-20, fee-on-transfer rejected),
withdrawal requests, quorum execution, per-asset timelock thresholds, guardian
cancellation, deterministic deployment.

Planned: ERC-1271, policy limits (week 5), recovery (week 6), fee accrual (week 5).
The reasoning is in [docs/adr/0006-vault-architecture.md](../docs/adr/0006-vault-architecture.md)
and the three decision records it points to.
