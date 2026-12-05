# contracts/

Solidity code: the vault, the factory, the policy module, the fee module and
their interfaces. Everything here is immutable by design: no proxy, no owner, no
pause. Migration means deploying a new vault with the client's signature.

## Planned layout

```text
src/
  PqVault.sol            deposits, balances, withdrawal quorum, timelock, ERC-1271
  PqVaultFactory.sol     CREATE2 deployment, fixed verifier addresses
  PqPolicy.sol           per-transaction and per-period limits
  PqFee.sol              time-based storage fee
  interfaces/
    IPqVerifier.sol      verify(pk, sig, digest) -> bool
test/
  unit/                  per-contract tests
  invariant/             asset, quorum and timelock invariants
  fork/                  Arbitrum fork tests against real USDC and ARB
script/
  Deploy.s.sol           deterministic deployment script
deployments/
  sepolia.json           deployed addresses and bytecode hashes
  one.json               mainnet addresses and bytecode hashes
```

## Status

Not implemented. Task 1.1 of [docs/dev-plan.md](../docs/dev-plan.md) only creates
the directory structure; contracts start at week 3.

## Toolchain

Foundry (`forge`, `cast`, `anvil`). Not installed yet — see
[docs/toolchain.md](../docs/toolchain.md). Solidity version is fixed when the
first contract lands, not before.

## Rules

- no `delegatecall`, no `selfdestruct`, no upgradeable storage;
- no administrative functions that can move funds;
- every audit finding gets a regression test;
- gas snapshot in CI: a regression above 5% fails the build.
