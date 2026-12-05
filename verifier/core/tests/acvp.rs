//! Known-answer tests from the NIST ACVP vectors for FIPS 204.
//!
//! The vectors are a committed subset of the official files; see
//! `tests/vectors/README.md` for provenance and the selection rule. They cover
//! key generation from a seed and signature verification, including negative
//! cases, for all three parameter sets.

use serde::Deserialize;

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};

#[derive(Debug, Deserialize)]
struct Fixture {
    keygen: Vec<KeyGenVector>,
    sigver: Vec<SigVerVector>,
}

#[derive(Debug, Deserialize)]
struct KeyGenVector {
    param: String,
    seed: String,
    pk: String,
}

#[derive(Debug, Deserialize)]
struct SigVerVector {
    param: String,
    pk: String,
    message: String,
    context: String,
    signature: String,
    valid: bool,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("vectors/acvp.json")).expect("fixture parses")
}

fn decode(hex_string: &str) -> Vec<u8> {
    hex::decode(hex_string.trim()).expect("hex decodes")
}

fn run_keygen<P: MlDsaParams>(vectors: &[KeyGenVector], param: &str) {
    let mut checked = 0;

    for vector in vectors.iter().filter(|v| v.param == param) {
        let seed = decode(&vector.seed);
        let expected = decode(&vector.pk);

        let mut actual = vec![0u8; pqcc_ml_dsa::public_key_len::<P>()];
        pqcc_ml_dsa::public_key_from_seed::<P>(&seed, &mut actual)
            .unwrap_or_else(|error| panic!("{} seed derivation failed: {error}", vector.param));

        assert_eq!(
            hex::encode(&actual),
            hex::encode(&expected),
            "{} public key does not match the ACVP vector",
            param
        );
        checked += 1;
    }

    assert!(checked > 0, "{param}: no key generation vectors");
}

fn run_sigver<P: MlDsaParams>(vectors: &[SigVerVector], param: &str) {
    let mut accepted = 0;
    let mut rejected = 0;

    for vector in vectors.iter().filter(|v| v.param == param) {
        let public_key = decode(&vector.pk);
        let signature = decode(&vector.signature);
        let message = decode(&vector.message);
        let context = decode(&vector.context);

        let result = pqcc_ml_dsa::verify::<P>(&public_key, &signature, &message, &context);

        if vector.valid {
            assert_eq!(
                result,
                Ok(()),
                "{param}: a valid vector was rejected: {result:?}"
            );
            accepted += 1;
        } else {
            assert!(result.is_err(), "{param}: an invalid vector was accepted");
            rejected += 1;
        }
    }

    assert!(accepted > 0, "{param}: no positive verification vectors");
    assert!(rejected > 0, "{param}: no negative verification vectors");
}

#[test]
fn keygen_matches_nist_vectors() {
    let fixture = fixture();
    run_keygen::<MlDsa44>(&fixture.keygen, "ML-DSA-44");
    run_keygen::<MlDsa65>(&fixture.keygen, "ML-DSA-65");
    run_keygen::<MlDsa87>(&fixture.keygen, "ML-DSA-87");
}

#[test]
fn sigver_matches_nist_vectors() {
    let fixture = fixture();
    run_sigver::<MlDsa44>(&fixture.sigver, "ML-DSA-44");
    run_sigver::<MlDsa65>(&fixture.sigver, "ML-DSA-65");
    run_sigver::<MlDsa87>(&fixture.sigver, "ML-DSA-87");
}

#[test]
fn length_and_context_errors_are_reported() {
    let fixture = fixture();
    let vector = fixture
        .sigver
        .iter()
        .find(|v| v.param == "ML-DSA-65" && v.valid)
        .expect("a positive ML-DSA-65 vector");
    let public_key = decode(&vector.pk);
    let signature = decode(&vector.signature);
    let message = decode(&vector.message);
    let context = decode(&vector.context);

    let mut short_key = public_key.clone();
    short_key.pop();
    assert_eq!(
        pqcc_ml_dsa::verify::<MlDsa65>(&short_key, &signature, &message, &context),
        Err(pqcc_ml_dsa::Error::PublicKeyLength { expected: 1952 })
    );

    let mut short_signature = signature.clone();
    short_signature.pop();
    assert_eq!(
        pqcc_ml_dsa::verify::<MlDsa65>(&public_key, &short_signature, &message, &context),
        Err(pqcc_ml_dsa::Error::SignatureLength { expected: 3309 })
    );

    let long_context = [0u8; 256];
    assert_eq!(
        pqcc_ml_dsa::verify::<MlDsa65>(&public_key, &signature, &message, &long_context),
        Err(pqcc_ml_dsa::Error::ContextTooLong)
    );
}

#[test]
fn a_tampered_signature_is_rejected() {
    let fixture = fixture();
    let vector = fixture
        .sigver
        .iter()
        .find(|v| v.param == "ML-DSA-44" && v.valid)
        .expect("a positive ML-DSA-44 vector");
    let public_key = decode(&vector.pk);
    let message = decode(&vector.message);
    let context = decode(&vector.context);

    let mut signature = decode(&vector.signature);
    // Flip a bit in the response vector: the encoding stays plausible, the
    // signature must not verify.
    let last = signature.len() - 1;
    signature[last] ^= 0x01;

    assert!(
        pqcc_ml_dsa::verify::<MlDsa44>(&public_key, &signature, &message, &context).is_err(),
        "a modified signature must not verify"
    );
}

#[cfg(feature = "sign")]
mod signing {
    use super::*;

    #[test]
    fn signing_round_trips_and_is_deterministic() {
        let seed = [0x42u8; pqcc_ml_dsa::SEED_LEN];
        let context = b"PQCC/v1/vault";
        let message = [0x11u8; 32];

        let mut public_key = [0u8; 1952];
        pqcc_ml_dsa::public_key_from_seed::<MlDsa65>(&seed, &mut public_key).unwrap();

        let mut first = [0u8; 3309];
        let mut second = [0u8; 3309];
        pqcc_ml_dsa::sign_deterministic::<MlDsa65>(&seed, &message, context, &mut first).unwrap();
        pqcc_ml_dsa::sign_deterministic::<MlDsa65>(&seed, &message, context, &mut second).unwrap();

        assert_eq!(first, second, "deterministic signing must be reproducible");
        pqcc_ml_dsa::verify_digest::<MlDsa65>(&public_key, &first, &message, context).unwrap();

        let mut other_message = message;
        other_message[0] ^= 0xff;
        assert!(
            pqcc_ml_dsa::verify_digest::<MlDsa65>(&public_key, &first, &other_message, context)
                .is_err(),
            "a signature must not verify over a different digest"
        );

        assert!(
            pqcc_ml_dsa::verify::<MlDsa65>(&public_key, &first, &message, b"other/context")
                .is_err(),
            "a signature must not verify under a different context"
        );
    }
}
