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

Not implemented. Prototype starts at week 3–4 of
[docs/dev-plan.md](../docs/dev-plan.md); the QR frame budget is measured at week 6.

## Risk to resolve early

An ML-DSA-87 signature plus public key is about 9.6 KB in base64, which needs
several QR frames. If the air-gapped flow is too slow or too error-prone, the
fallback is signing a file on removable media. This must be decided by
measurement, not by assumption.
