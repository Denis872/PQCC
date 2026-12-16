//! ML-DSA-65 verifier for Arbitrum Stylus.
//!
//! Stateless and immutable: the contract holds no funds, no owner and no
//! configuration. It exposes one operation, [`verify`](Verifier::verify), and a
//! few constants so a client can check that it talks to the right deployment.
//!
//! One parameter set per contract is deliberate. The 24 KB compressed limit is
//! shared by everything in the binary, and a contract that can verify three
//! parameter sets cannot fit all three verification routines.

#![cfg_attr(not(any(test, feature = "export-abi")), no_main)]
extern crate alloc;

use pqcc_ml_dsa::{MlDsa65, CONTEXT_VAULT};
use stylus_sdk::{
    abi::Bytes,
    alloy_primitives::{B256, U256},
    prelude::*,
};

/// ML-DSA-65 verifier.
#[entrypoint]
#[storage]
pub struct Verifier;

#[public]
impl Verifier {
    /// Verifies an ML-DSA-65 signature over a 32-byte digest.
    ///
    /// The digest is the domain-separated hash a vault builds for a withdrawal
    /// intent. Returns `true` only for a valid signature by the key that hashes
    /// to the expected signer; malformed input returns `false` and never reverts,
    /// so a caller can treat this as a predicate.
    pub fn verify(&self, public_key: Bytes, signature: Bytes, digest: B256) -> bool {
        let mut digest_bytes = [0u8; 32];
        digest_bytes.copy_from_slice(digest.as_slice());
        pqcc_ml_dsa::verify_digest::<MlDsa65>(&public_key, &signature, &digest_bytes, CONTEXT_VAULT)
            .is_ok()
    }

    /// Parameter set identifier: 65.
    #[selector(name = "parameter_set")]
    pub fn parameter_set(&self) -> U256 {
        U256::from(65u64)
    }

    /// Encoded public key length expected by this verifier, in bytes.
    #[selector(name = "public_key_len")]
    pub fn public_key_len(&self) -> U256 {
        U256::from(pqcc_ml_dsa::public_key_len::<MlDsa65>() as u64)
    }

    /// Encoded signature length expected by this verifier, in bytes.
    #[selector(name = "signature_len")]
    pub fn signature_len(&self) -> U256 {
        U256::from(pqcc_ml_dsa::signature_len::<MlDsa65>() as u64)
    }
}
