//! Signs a 32-byte digest with the ML-DSA key derived from a seed.
//!
//! The vault verifies a signature over a domain-separated digest with the context
//! `"vault"`, so this binary signs exactly that: the digest bytes as the message and
//! the same context. It exists for the end-to-end scenario, where the digest is only
//! known after the withdrawal request is on chain.
//!
//! Output is one line of JSON:
//!
//! ```text
//! {"param":44,"public_key":"0x…","pk_hash":"0x…","signature":"0x…"}
//! ```

use std::process::ExitCode;

use pqcc_ml_dsa::{
    public_key_from_seed, public_key_len, sign_deterministic, signature_len, MlDsa44, MlDsa65,
    MlDsa87, MlDsaParams, CONTEXT_VAULT,
};
use sha3::{Digest, Keccak256};

fn main() -> ExitCode {
    let mut param = 44u16;
    let mut seed = None;
    let mut digest = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--param" => param = args.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            "--seed" => seed = args.next(),
            "--digest" => digest = args.next(),
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(seed) = seed.and_then(|v| decode_hex(&v, 32)) else {
        eprintln!("--seed must be 32 bytes of hex");
        return ExitCode::FAILURE;
    };
    let Some(digest) = digest.and_then(|v| decode_hex(&v, 32)) else {
        eprintln!("--digest must be 32 bytes of hex");
        return ExitCode::FAILURE;
    };

    match param {
        44 => emit::<MlDsa44>(44, &seed, &digest),
        65 => emit::<MlDsa65>(65, &seed, &digest),
        87 => emit::<MlDsa87>(87, &seed, &digest),
        other => {
            eprintln!("unsupported parameter set: {other}");
            ExitCode::FAILURE
        }
    }
}

fn emit<P: MlDsaParams>(param: u16, seed: &[u8], digest: &[u8]) -> ExitCode {
    let mut public_key = vec![0u8; public_key_len::<P>()];
    if let Err(error) = public_key_from_seed::<P>(seed, &mut public_key) {
        eprintln!("key derivation failed: {error}");
        return ExitCode::FAILURE;
    }

    let mut signature = vec![0u8; signature_len::<P>()];
    if let Err(error) = sign_deterministic::<P>(seed, digest, CONTEXT_VAULT, &mut signature) {
        eprintln!("signing failed: {error}");
        return ExitCode::FAILURE;
    }

    let pk_hash = Keccak256::digest(&public_key);

    println!(
        "{{\"param\":{param},\"public_key\":\"0x{}\",\"pk_hash\":\"0x{}\",\"signature\":\"0x{}\"}}",
        hex_encode(&public_key),
        hex_encode(&pk_hash),
        hex_encode(&signature)
    );
    ExitCode::SUCCESS
}

fn decode_hex(value: &str, expected: usize) -> Option<Vec<u8>> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    if trimmed.len() != expected * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(expected);
    for index in (0..trimmed.len()).step_by(2) {
        out.push(u8::from_str_radix(&trimmed[index..index + 2], 16).ok()?);
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqcc_ml_dsa::verify_digest;

    #[test]
    fn produces_a_signature_the_core_accepts() {
        let seed = [7u8; 32];
        let digest = [9u8; 32];

        let mut public_key = vec![0u8; public_key_len::<MlDsa44>()];
        public_key_from_seed::<MlDsa44>(&seed, &mut public_key).unwrap();

        let mut signature = vec![0u8; signature_len::<MlDsa44>()];
        sign_deterministic::<MlDsa44>(&seed, &digest, CONTEXT_VAULT, &mut signature).unwrap();

        verify_digest::<MlDsa44>(&public_key, &signature, &digest, CONTEXT_VAULT)
            .expect("the signer and the verifier must agree on message and context");
    }

    #[test]
    fn rejects_a_digest_under_another_context() {
        let seed = [7u8; 32];
        let digest = [9u8; 32];

        let mut public_key = vec![0u8; public_key_len::<MlDsa44>()];
        public_key_from_seed::<MlDsa44>(&seed, &mut public_key).unwrap();

        let mut signature = vec![0u8; signature_len::<MlDsa44>()];
        sign_deterministic::<MlDsa44>(&seed, &digest, CONTEXT_VAULT, &mut signature).unwrap();

        assert!(verify_digest::<MlDsa44>(&public_key, &signature, &digest, b"other").is_err());
    }
}
