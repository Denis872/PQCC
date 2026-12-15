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
core/         no_std ML-DSA wrapper over RustCrypto `ml-dsa` (+ ACVP & fuzz tests)
stylus-44/    Stylus entrypoint, parameter set 44
stylus-65/    Stylus entrypoint, parameter set 65
stylus-87/    Stylus entrypoint, parameter set 87
cli-bench/    native benchmarks and gas measurement fixture generator
cli-sign/     deterministic host signing CLI for e2e and tooling
fuzz/         standalone cargo-fuzz (libFuzzer) targets for verify()
diff-liboqs/  standalone differential test runner comparing pqcc_ml_dsa vs liboqs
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

The shared core and the three Stylus wrappers are implemented, deployed and
measured. Contracts build for `wasm32-unknown-unknown`, pass the compressed-size
gate (15.8-16.4 KB as reported by `cargo stylus`), and the core passes the NIST
ACVP vectors and deterministic boundary/mutation fuzz tests for all three
parameter sets. Differential testing against `liboqs` (`diff-liboqs/`) and
`cargo-fuzz` targets (`fuzz/`) are isolated in their own workspaces and wired
into `.github/workflows/diff-liboqs.yml` (`≥10⁶` cases on Linux CI).

| Component | Status |
|---|---|
| `core/` | implemented; ACVP vectors & deterministic fuzz/mutation tests pass |
| `stylus-44/`, `stylus-65/`, `stylus-87/` | deployed on a devnode, 373k / 559k / 856k gas per verification |
| `cli-bench/` / `cli-sign/` | implemented, benchmarking & e2e signing utilities |
| `fuzz/` | standalone `libFuzzer` targets (`verify_arbitrary`, `verify_exact_lengths`) |
| `diff-liboqs/` | standalone `liboqs 0.15.0` differential harness; runs `≥10⁶` checks in Linux CI |

The gas numbers are above the Gate 0 threshold for ML-DSA-65 and ML-DSA-87; see
[docs/benchmarks.md](../docs/benchmarks.md) for the conditions and the cost
estimate.

### Built for wasm only

A Stylus contract links against host functions that exist in the Arbitrum VM, not
on a desktop. Building a contract crate for the host target fails with unresolved
symbols, so:

- contracts: `cargo build --release --target wasm32-unknown-unknown`;
- core tests: `cargo test -p pqcc-ml-dsa` (host, no contract linking).

`cargo stylus check` and `cargo stylus deploy` additionally require a `Stylus.toml`
manifest: one at the workspace root with a `[workspace]` table and one in each
contract crate with `[workspace.networks]` and `[contract]`. Without it the CLI
stops with `error: missing Stylus.toml` before it looks at the binary.

The CI encodes exactly this split: host lints and tests for the core, wasm lints,
build, size and module checks for the contracts.

## Core API

`core/` is generic over the parameter set, so a verifier build monomorphises one
set and a test binary exercises all three:

```rust
// verification, no_std, no alloc
pqcc_ml_dsa::verify::<MlDsa65>(&public_key, &signature, message, context)?;

// key derivation from the 32-byte seed
pqcc_ml_dsa::public_key_from_seed::<MlDsa65>(&seed, &mut public_key)?;

// signing, feature "sign", wallet and CLI only
pqcc_ml_dsa::sign_deterministic::<MlDsa65>(&seed, message, context, &mut signature)?;
```

Verification is the only operation compiled into a verifier contract. Signing is
behind the `sign` feature on purpose: it must never be part of the on-chain
binary.

## Measurement

```powershell
cargo build --release --target wasm32-unknown-unknown
python -c "import brotli,pathlib; d=pathlib.Path('<path>.wasm').read_bytes(); print(len(d), len(brotli.compress(d, quality=11)))"
```

The first number is raw size, the second is brotli q11. Gate 0 compares the
compressed size and the gas measured on Arbitrum Sepolia.
