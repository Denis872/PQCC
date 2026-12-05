# verifier/

ML-DSA signature verification in Rust, compiled three ways from one core:

1. Stylus contract on Arbitrum (`wasm32-unknown-unknown`) — one immutable
   contract per parameter set: 44, 65, 87;
2. WASM signer inside the browser wallet;
3. native CLI used for benchmarks, known-answer tests and differential tests.

One core, three targets is a deliberate requirement: a signature verified
off-chain must verify on-chain, and the only way to guarantee that is to run the
same code.

## Planned layout

```text
core/         no_std ML-DSA wrapper over RustCrypto `ml-dsa`
stylus-44/    Stylus entrypoint, parameter set 44
stylus-65/    Stylus entrypoint, parameter set 65
stylus-87/    Stylus entrypoint, parameter set 87
cli-bench/    native benchmarks, KAT/ACVP vectors, liboqs differential tests
```

## Constraints

| Constraint | Value | Source |
|---|---|---|
| compressed WASM per build | ≤ 24 KB, CI gate at 22 KB | Arbitrum Stylus |
| raw WASM | ≤ 128 KB | Arbitrum Stylus |
| gas per verification | 44/65 ≤ 500k, 87 ≤ 650k | Gate 0 |
| signature sizes | 44: 2420 B, 65: 3309 B, 87: 4627 B | FIPS 204 |
| public key sizes | 44: 1312 B, 65: 1952 B, 87: 2592 B | FIPS 204 |

One parameter set per contract, no runtime flags. Three separate builds keep each
binary under the limit and keep the audit surface small.

## Status

Not implemented. The size spike is week 1 of [docs/dev-plan.md](../docs/dev-plan.md).

## Measurement

```powershell
cargo build --release --target wasm32-unknown-unknown
python -c "import brotli,pathlib; d=pathlib.Path('<path>.wasm').read_bytes(); print(len(d), len(brotli.compress(d, quality=11)))"
```

The first number is raw size, the second is brotli q11. Gate 0 compares the
compressed size and the gas measured on Arbitrum Sepolia.
