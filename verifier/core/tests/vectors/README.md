# ACVP vectors

`acvp.json` is a committed subset of the official NIST ACVP test vectors for
ML-DSA (FIPS 204). Tests must not depend on the network, and the full files are
several megabytes, so the subset is extracted once and checked in.

## Source

| Item | Value |
|---|---|
| Repository | https://github.com/usnistgov/ACVP-Server |
| Directory | `gen-val/json-files/ML-DSA-keyGen-FIPS204`, `ML-DSA-sigVer-FIPS204` |
| Files | `prompt.json` and `expectedResults.json` of each directory |
| Revision | FIPS 204 |
| Extracted | 2026-12-05 |
| Versions | `vsId` recorded in the `source` object of `acvp.json` |

## Selection rule

Deterministic and reproducible, so the file can be regenerated and diffed:

- **keyGen**: the first two test cases of each parameter set, ordered by `tcId`;
- **sigVer**: the first two passing and the first failing test case of each
  parameter set, ordered by `tcId`.

Every vector keeps the original hex strings. A refresh changes `source` and the
selection only if the upstream files change; the diff is the review.

## What the tests assert

- `keygen_matches_nist_vectors` — a 32-byte seed expands to the expected public
  key for ML-DSA-44, 65 and 87.
- `sigver_matches_nist_vectors` — valid vectors verify, invalid vectors do not,
  for all three parameter sets.
- `length_and_context_errors_are_reported`, `a_tampered_signature_is_rejected` —
  the failure paths that a verifier hits on hostile input.
- `signing::signing_round_trips_and_is_deterministic` (feature `sign`) — signing
  is reproducible, verifies, and is bound to the message and the context.

## Why not sigGen vectors

The upstream sigGen tests provide an **expanded** secret key (2560–4896 bytes,
`skDecode`), while this project derives keys from a 32-byte seed. The upstream
crate can decode expanded keys, but that path is marked deprecated and panics on
malformed input, so it is not used. Signing is covered by round-trip and
determinism tests instead, and verification — the only operation on chain — is
covered by the official vectors.
