# Contracts

`PqVault` holds assets and moves them only on a quorum of ML-DSA signatures verified
by an immutable Stylus contract. `PqVaultFactory` deploys vaults with CREATE2 and pins
one verifier per parameter set. There is no owner, no pause and no upgrade path.

## Running

```bash
forge build --sizes
forge fmt --check
forge test
forge snapshot --no-match-path "test/{invariant,fork}/*" --snap .gas-snapshot.current
python ../ops/ci/check_gas_snapshot.py --baseline .gas-snapshot --current .gas-snapshot.current --max-regression-pct 5.0
FOUNDRY_PROFILE=deep forge test --match-path test/invariant/PqVaultInvariant.t.sol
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

## End-to-end scenario

`test/Scenario.t.sol` walks the path a client takes, in order, on the real contracts:
fund the vault with ETH and USDC, pay a vendor below the threshold, queue a large
withdrawal and watch the timelock hold it, cancel it with guardian keys, re-issue and
execute after 48 hours, fail a cross-vault replay, and fail a reentrancy attempt from
the beneficiary. It ends with the invariant that what the vault owes equals what it
holds.

The mock verifier accepts a 32-byte signature equal to the digest it is checked
against, not an arbitrary marker byte. That is what makes the replay steps meaningful:
a signature produced for one vault, request or domain does not verify against another.

`requestDigest(id, asset, to, amount, deadline)` and `cancelDigest(id)` are public for
the same reason on the client side: a signer app needs the exact bytes to sign for a
request or cancellation, and reimplementing the domain off-chain is how signatures drift
out of sync with the contract.

## Scope of this version

Implemented: deposits (native and allowlisted ERC-20, fee-on-transfer rejected),
signer-authorized withdrawal requests (`requestDigest`), quorum execution, per-asset
timelock thresholds, guardian cancellation, permissionless `expireWithdrawal` after
deadline, per-asset spend limits (`PqPolicy`), pro-rata custody fee accrual
(`PqFee`, 0–25 bps, capped at remaining balance with non-blocking fallback to
`claimableFee`), guardian recovery with owner veto, deterministic deployment
(`PqVaultFactory`), ERC-1271 signature validation (`isValidSignature(bytes32,bytes)`
returning `0x1626ba7e` and Safe v1.1–v1.4 `isValidSignature(bytes,bytes)` overload
returning `0x20c13b0b`, over `erc1271Digest(hash)` with `abi.encode(publicKeys, signatures)`),
stateful Foundry invariant tests (`test/invariant/PqVaultInvariant.t.sol`, verified for
1,000,000 calls under `FOUNDRY_PROFILE=deep`), and Arbitrum One fork integration tests
(`test/fork/ArbitrumFork.t.sol` covering live Circle `USDC` blacklisting/unblacklisting,
`ARB`, and `Safe v1.4.1`; skipped offline unless `ARBITRUM_ONE_RPC_URL` is set).

The reasoning is in [docs/adr/0006-vault-architecture.md](../docs/adr/0006-vault-architecture.md)
and the three decision records it points to.
