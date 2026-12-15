//! Fuzz-style property and boundary tests for the ML-DSA verifier core.
//!
//! Ensures malformed keys, signatures, digests, messages, and contexts never
//! panic and always evaluate to `Err` (`false` at the Stylus boundary) across
//! ML-DSA-44, ML-DSA-65, and ML-DSA-87.
//!
//! Uses a deterministic PRNG (`PQCC_FUZZ_SEED`, `PQCC_FUZZ_CASES`) with zero
//! external dependencies so the suite runs identically in local sandboxes and CI.

use std::env;
use std::panic::{catch_unwind, AssertUnwindSafe};

use pqcc_ml_dsa::{
    public_key_len, signature_len, verify, verify_digest, Error, MlDsa44, MlDsa65, MlDsa87,
    MlDsaParams, CONTEXT_VAULT, MAX_CONTEXT_LEN,
};

const DEFAULT_SEED: u64 = 0x5051_4343_4655_5A5A;

struct Rng(u64);

impl Rng {
    fn from_env(salt: u64) -> Self {
        let base = env::var("PQCC_FUZZ_SEED")
            .ok()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(DEFAULT_SEED);
        Self(base ^ salt)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_usize(&mut self, max_exclusive: usize) -> usize {
        if max_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max_exclusive
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
    }

    fn vec(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }
}

fn case_count(default: usize) -> usize {
    env::var("PQCC_FUZZ_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn check_no_panic_rejects<P: MlDsaParams>(pk: &[u8], sig: &[u8], msg: &[u8], ctx: &[u8]) {
    let verdict = catch_unwind(AssertUnwindSafe(|| verify::<P>(pk, sig, msg, ctx)));
    let err = verdict.expect("verify must never panic").unwrap_err();

    if ctx.len() > MAX_CONTEXT_LEN {
        assert_eq!(err, Error::ContextTooLong);
    } else if pk.len() != public_key_len::<P>() {
        assert_eq!(
            err,
            Error::PublicKeyLength {
                expected: public_key_len::<P>(),
            }
        );
    } else if sig.len() != signature_len::<P>() {
        assert_eq!(
            err,
            Error::SignatureLength {
                expected: signature_len::<P>(),
            }
        );
    }

    if msg.len() == 32 {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(msg);
        let digest_verdict = catch_unwind(AssertUnwindSafe(|| {
            verify_digest::<P>(pk, sig, &digest, ctx)
        }));
        assert!(digest_verdict
            .expect("verify_digest must never panic")
            .is_err());
    }
}

fn check_exact_random_rejects<P: MlDsaParams>(rng: &mut Rng, cases: usize) {
    let pk_len = public_key_len::<P>();
    let sig_len = signature_len::<P>();
    let mut pk = vec![0u8; pk_len];
    let mut sig = vec![0u8; sig_len];
    let mut digest = [0u8; 32];

    for case in 0..cases {
        rng.fill(&mut pk);
        rng.fill(&mut sig);
        rng.fill(&mut digest);

        let res = catch_unwind(AssertUnwindSafe(|| {
            verify_digest::<P>(&pk, &sig, &digest, CONTEXT_VAULT)
        }));
        let err = res
            .unwrap_or_else(|_| panic!("verify_digest panicked on exact-length case {case}"))
            .unwrap_err();
        assert!(
            matches!(err, Error::MalformedSignature | Error::InvalidSignature),
            "unexpected error on exact-length case {case}: {err:?}"
        );
    }
}

#[test]
fn boundary_lengths_and_cross_parameter_rejected() {
    fn test_boundaries<P: MlDsaParams>() {
        let pk_len = public_key_len::<P>();
        let sig_len = signature_len::<P>();
        let digest = [0x5Au8; 32];

        for &bad_pk_len in &[0usize, 1, pk_len - 1, pk_len + 1, pk_len + 64] {
            let pk = vec![0xAAu8; bad_pk_len];
            let sig = vec![0xBBu8; sig_len];
            assert_eq!(
                verify_digest::<P>(&pk, &sig, &digest, CONTEXT_VAULT),
                Err(Error::PublicKeyLength { expected: pk_len })
            );
        }

        for &bad_sig_len in &[0usize, 1, sig_len - 1, sig_len + 1, sig_len + 64] {
            let pk = vec![0xAAu8; pk_len];
            let sig = vec![0xBBu8; bad_sig_len];
            assert_eq!(
                verify_digest::<P>(&pk, &sig, &digest, CONTEXT_VAULT),
                Err(Error::SignatureLength { expected: sig_len })
            );
        }

        let pk = vec![0u8; pk_len];
        let sig = vec![0u8; sig_len];
        let ctx_255 = [0x11u8; MAX_CONTEXT_LEN];
        let ctx_256 = [0x11u8; MAX_CONTEXT_LEN + 1];
        assert!(verify_digest::<P>(&pk, &sig, &digest, &ctx_255).is_err());
        assert_eq!(
            verify_digest::<P>(&pk, &sig, &digest, &ctx_256),
            Err(Error::ContextTooLong)
        );

        let mut pk_buf = vec![0u8; pk_len - 1];
        assert_eq!(
            pqcc_ml_dsa::public_key_from_seed::<P>(&[7u8; 32], &mut pk_buf),
            Err(Error::PublicKeyLength { expected: pk_len })
        );
        let mut pk_ok = vec![0u8; pk_len];
        assert_eq!(
            pqcc_ml_dsa::public_key_from_seed::<P>(&[7u8; 31], &mut pk_ok),
            Err(Error::SeedLength {
                expected: pqcc_ml_dsa::SEED_LEN,
            })
        );
    }

    test_boundaries::<MlDsa44>();
    test_boundaries::<MlDsa65>();
    test_boundaries::<MlDsa87>();

    // Cross-parameter confusion must always fail with PublicKeyLength.
    let pk44 = vec![0u8; public_key_len::<MlDsa44>()];
    let sig44 = vec![0u8; signature_len::<MlDsa44>()];
    let pk65 = vec![0u8; public_key_len::<MlDsa65>()];
    let sig65 = vec![0u8; signature_len::<MlDsa65>()];
    let pk87 = vec![0u8; public_key_len::<MlDsa87>()];
    let sig87 = vec![0u8; signature_len::<MlDsa87>()];
    let digest = [0u8; 32];

    assert_eq!(
        verify_digest::<MlDsa65>(&pk44, &sig44, &digest, CONTEXT_VAULT),
        Err(Error::PublicKeyLength {
            expected: public_key_len::<MlDsa65>(),
        })
    );
    assert_eq!(
        verify_digest::<MlDsa87>(&pk65, &sig65, &digest, CONTEXT_VAULT),
        Err(Error::PublicKeyLength {
            expected: public_key_len::<MlDsa87>(),
        })
    );
    assert_eq!(
        verify_digest::<MlDsa44>(&pk87, &sig87, &digest, CONTEXT_VAULT),
        Err(Error::PublicKeyLength {
            expected: public_key_len::<MlDsa44>(),
        })
    );
}

#[test]
fn arbitrary_garbage_never_panics_and_rejects() {
    let mut rng = Rng::from_env(1);
    let cases = case_count(3_000);

    for case in 0..cases {
        let param = case % 3;
        let pk_len = match (case % 4, param) {
            (0, 0) => public_key_len::<MlDsa44>(),
            (0, 1) => public_key_len::<MlDsa65>(),
            (0, _) => public_key_len::<MlDsa87>(),
            _ => rng.gen_usize(3_000),
        };
        let sig_len = match (case % 5, param) {
            (0, 0) => signature_len::<MlDsa44>(),
            (0, 1) => signature_len::<MlDsa65>(),
            (0, _) => signature_len::<MlDsa87>(),
            _ => rng.gen_usize(5_000),
        };
        let msg_len = if case % 3 == 0 {
            32
        } else {
            rng.gen_usize(128)
        };
        let ctx_len = if case % 7 == 0 {
            MAX_CONTEXT_LEN + 1 + rng.gen_usize(32)
        } else {
            rng.gen_usize(MAX_CONTEXT_LEN + 1)
        };

        let pk = rng.vec(pk_len);
        let sig = rng.vec(sig_len);
        let msg = rng.vec(msg_len);
        let ctx = rng.vec(ctx_len);

        match param {
            0 => check_no_panic_rejects::<MlDsa44>(&pk, &sig, &msg, &ctx),
            1 => check_no_panic_rejects::<MlDsa65>(&pk, &sig, &msg, &ctx),
            _ => check_no_panic_rejects::<MlDsa87>(&pk, &sig, &msg, &ctx),
        }
    }
}

#[test]
fn exact_length_random_bytes_never_panic_and_reject() {
    let mut rng = Rng::from_env(2);
    let cases = case_count(3_000);
    let per_set = (cases / 3).max(1);

    check_exact_random_rejects::<MlDsa44>(&mut rng, per_set);
    check_exact_random_rejects::<MlDsa65>(&mut rng, per_set);
    check_exact_random_rejects::<MlDsa87>(&mut rng, per_set);
}

#[cfg(feature = "sign")]
mod signed_mutations {
    use super::*;

    fn test_mutated<P: MlDsaParams>(rng: &mut Rng) {
        let mut seed = [0u8; 32];
        let mut digest = [0u8; 32];
        rng.fill(&mut seed);
        rng.fill(&mut digest);

        let pk_len = public_key_len::<P>();
        let sig_len = signature_len::<P>();
        let mut pk = vec![0u8; pk_len];
        let mut sig = vec![0u8; sig_len];

        pqcc_ml_dsa::public_key_from_seed::<P>(&seed, &mut pk).unwrap();
        pqcc_ml_dsa::sign_deterministic::<P>(&seed, &digest, CONTEXT_VAULT, &mut sig).unwrap();
        assert_eq!(
            verify_digest::<P>(&pk, &sig, &digest, CONTEXT_VAULT),
            Ok(())
        );

        let mask = (rng.next_u64() as u8) | 1;

        let mut bad_pk = pk.clone();
        let pk_idx = rng.gen_usize(pk_len);
        bad_pk[pk_idx] ^= mask;
        assert!(verify_digest::<P>(&bad_pk, &sig, &digest, CONTEXT_VAULT).is_err());

        let mut bad_sig = sig.clone();
        let sig_idx = rng.gen_usize(sig_len);
        bad_sig[sig_idx] ^= mask;
        assert!(verify_digest::<P>(&pk, &bad_sig, &digest, CONTEXT_VAULT).is_err());

        let mut bad_digest = digest;
        let msg_idx = rng.gen_usize(32);
        bad_digest[msg_idx] ^= mask;
        assert!(verify_digest::<P>(&pk, &sig, &bad_digest, CONTEXT_VAULT).is_err());

        assert!(verify_digest::<P>(&pk, &sig, &digest, b"").is_err());
        assert!(verify_digest::<P>(&pk, &sig, &digest, b"vault!").is_err());

        assert_eq!(
            verify_digest::<P>(&pk, &sig[..sig_len - 1], &digest, CONTEXT_VAULT),
            Err(Error::SignatureLength { expected: sig_len })
        );
        let mut extended_sig = sig;
        extended_sig.push(0);
        assert_eq!(
            verify_digest::<P>(&pk, &extended_sig, &digest, CONTEXT_VAULT),
            Err(Error::SignatureLength { expected: sig_len })
        );
    }

    #[test]
    fn mutated_valid_signatures_always_rejected() {
        let mut rng = Rng::from_env(3);
        let cases = case_count(90).min(300);
        for case in 0..cases {
            match case % 3 {
                0 => test_mutated::<MlDsa44>(&mut rng),
                1 => test_mutated::<MlDsa65>(&mut rng),
                _ => test_mutated::<MlDsa87>(&mut rng),
            }
        }
    }
}
