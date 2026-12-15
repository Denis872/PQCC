# wallet/

Browser signer for vault owners. Keys are generated and used locally; the private
key never leaves the client's device or the air-gapped second device.

## Flow

```text
online device:  build intent -> digest -> request signature
offline device: sign digest with ML-DSA -> return signature
online device:  submit request and execute after the timelock
```

The offline device is the hardware confirmation. Hardware wallets do not support
ML-DSA today, so an air-gapped device with a camera is the closest equivalent
that does not require trusting a custodian.

## Scope

| In scope for v1 | Out of scope |
|---|---|
| key generation from seed, backup phrase | mobile application |
| ML-DSA signing in WASM | custody, cloud key storage |
| air-gapped QR exchange | multi-device sync |
| deposit, withdrawal request, quorum collection | portfolio analytics |
| ERC-1271 signature display for Safe | swaps, yield |

## Status

The signer crate exists. `src/lib.rs` derives keys from a seed and signs the vault digest;
`src/abi.rs` exposes the same functions to a browser through one linear buffer, without
wasm-bindgen or a bundler. Seven tests assert what matters: the core — the same code the
Stylus verifier runs — accepts the signature for all three parameter sets, rejects it under
another context and under another digest, and that signing is deterministic. The wasm build
is ~207 KB and is compiled in CI on every push.

Completed for Phase 0: the browser vault console (`deposit`, withdrawal request queue,
`PqPolicy` checks, M-of-N ML-DSA quorum bundle export/import, guardian recovery, and
ERC-1271 Safe signing) lives at [site/vault.html](../site/vault.html), and the
air-gapped offline signer (`PQCCREQ1` / Base45 `PQCC1` animated QR + removable-media
`.json` fallback) lives at [site/airgap.html](../site/airgap.html) with measured frame
counts (`12` frames for ML-DSA-44 in `V12-L`, `17–22` for ML-DSA-87) documented in
[docs/reports/airgap-qr.md](../docs/reports/airgap-qr.md).

## Demo

```bash
cd wallet
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/pqcc_wallet.wasm demo/
node demo/smoke.mjs                      # same calls the page makes, no browser needed
python -m http.server --directory demo    # open http://localhost:8000
```

The page generates a random seed in the tab, derives the public key, signs a digest and
verifies the signature with the same routine the Stylus contract runs. Nothing leaves the
page: there is no network call after the wasm is loaded.

`demo/smoke.mjs` exists because a browser is not a test runner. It instantiates the same
wasm under Node, signs for all three parameter sets, verifies each signature, and asserts
that a tampered digest is rejected. CI runs it on every push.

## Risk to resolve early

An ML-DSA-87 signature plus public key is about 9.6 KB in base64, which needs
several QR frames. If the air-gapped flow is too slow or too error-prone, the
fallback is signing a file on removable media. This must be decided by
measurement, not by assumption.
