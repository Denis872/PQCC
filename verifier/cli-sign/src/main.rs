//! Signs a 32-byte digest with the client wallet signer.
//!
//! The vault verifies a signature over a domain-separated digest with the context
//! `"vault"`. This binary is a thin CLI over [`pqcc_wallet`], so the end-to-end scenario
//! and the browser signer share one implementation instead of two that drift apart.
//!
//! Output is one line of JSON:
//!
//! ```text
//! {"param":44,"public_key":"0x…","pk_hash":"0x…","signature":"0x…"}
//! ```

use std::process::ExitCode;

use pqcc_wallet::{public_key, public_key_hash, sign_digest, ParameterSet};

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
    let Some(parameter_set) = ParameterSet::from_number(param) else {
        eprintln!("unsupported parameter set: {param}");
        return ExitCode::FAILURE;
    };

    let key = match public_key(&seed, parameter_set) {
        Ok(key) => key,
        Err(error) => {
            eprintln!("key derivation failed: {error:?}");
            return ExitCode::FAILURE;
        }
    };
    let hash = match public_key_hash(&seed, parameter_set) {
        Ok(hash) => hash,
        Err(error) => {
            eprintln!("key hash failed: {error:?}");
            return ExitCode::FAILURE;
        }
    };
    let signature = match sign_digest(&seed, &digest, parameter_set) {
        Ok(signature) => signature,
        Err(error) => {
            eprintln!("signing failed: {error:?}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "{{\"param\":{param},\"public_key\":\"0x{}\",\"pk_hash\":\"0x{}\",\"signature\":\"0x{}\"}}",
        hex_encode(&key),
        hex_encode(&hash),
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
