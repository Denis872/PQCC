//! Emits a signing fixture for gas measurement.
//!
//! Measuring the cost of a verification needs a **valid** signature: an invalid
//! one makes the contract return `false` early and the gas number is too low.
//! This binary derives a key from a fixed seed, signs a fixed digest with the
//! vault context, and prints the three values the contract takes:
//!
//! ```text
//! cargo run -q -p pqcc-bench -- 65
//! ```
//!
//! The seed and the digest are constants on purpose: the same input must be used
//! on every network and every run, so the numbers are comparable. This is test
//! material only; the seed is public and must never hold real assets.
//!
//! Output is one line of JSON so a shell script can read it with `jq`.

use std::env;
use std::process::ExitCode;

use pqcc_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, CONTEXT_VAULT};

/// Public test seed. Never use it for anything that holds value.
const TEST_SEED: [u8; 32] = [0x42; 32];

/// The digest the fixture signs; any 32 bytes work, a constant keeps runs comparable.
const TEST_DIGEST: [u8; 32] = [0x11; 32];

fn emit<P: MlDsaParams>(label: &str) -> Result<(), String> {
    let mut public_key = vec![0u8; pqcc_ml_dsa::public_key_len::<P>()];
    pqcc_ml_dsa::public_key_from_seed::<P>(&TEST_SEED, &mut public_key)
        .map_err(|error| format!("key derivation failed: {error}"))?;

    let mut signature = vec![0u8; pqcc_ml_dsa::signature_len::<P>()];
    pqcc_ml_dsa::sign_deterministic::<P>(&TEST_SEED, &TEST_DIGEST, CONTEXT_VAULT, &mut signature)
        .map_err(|error| format!("signing failed: {error}"))?;

    println!(
        "{{\"param\":\"{label}\",\"context\":\"{}\",\"public_key\":\"0x{}\",\"signature\":\"0x{}\",\"digest\":\"0x{}\"}}",
        String::from_utf8_lossy(CONTEXT_VAULT),
        hex::encode(&public_key),
        hex::encode(&signature),
        hex::encode(TEST_DIGEST),
    );
    Ok(())
}

fn main() -> ExitCode {
    let param = env::args().nth(1).unwrap_or_else(|| "65".to_string());

    let result = match param.as_str() {
        "44" => emit::<MlDsa44>("ML-DSA-44"),
        "65" => emit::<MlDsa65>("ML-DSA-65"),
        "87" => emit::<MlDsa87>("ML-DSA-87"),
        other => {
            eprintln!("unsupported parameter set: {other}");
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
