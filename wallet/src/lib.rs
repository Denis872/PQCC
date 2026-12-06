//! Client-side signer for a vault owner.
//!
//! The seed never leaves the device: every function here takes it as an argument and
//! returns public data or a signature. There is no key storage, no network access and no
//! randomness beyond what the caller supplies, which is what makes the same code usable
//! in a browser, in a native CLI and behind an air-gapped QR exchange.
//!
//! The signature is produced with the context `"vault"` over the 32-byte digest that the
//! vault computes. That is exactly what the Stylus verifier checks, so a signature made
//! here verifies on chain without translation.

use pqcc_ml_dsa::{
    public_key_from_seed, public_key_len, sign_deterministic, signature_len, verify_digest, Error,
    MlDsa44, MlDsa65, MlDsa87, CONTEXT_VAULT, SEED_LEN,
};
use sha3::{Digest, Keccak256};

/// Browser ABI: one linear buffer, five calls. Compiled for every target so its
/// buffer logic can be tested natively.
pub mod abi;

/// ML-DSA parameter set, as the number the vault factory uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl ParameterSet {
    /// Parses the parameter set the way the contracts name it.
    pub fn from_number(value: u16) -> Option<Self> {
        match value {
            44 => Some(Self::MlDsa44),
            65 => Some(Self::MlDsa65),
            87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// The number the vault factory expects.
    pub fn number(self) -> u16 {
        match self {
            Self::MlDsa44 => 44,
            Self::MlDsa65 => 65,
            Self::MlDsa87 => 87,
        }
    }

    /// Encoded public key length for this set.
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => public_key_len::<MlDsa44>(),
            Self::MlDsa65 => public_key_len::<MlDsa65>(),
            Self::MlDsa87 => public_key_len::<MlDsa87>(),
        }
    }

    /// Encoded signature length for this set.
    pub fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => signature_len::<MlDsa44>(),
            Self::MlDsa65 => signature_len::<MlDsa65>(),
            Self::MlDsa87 => signature_len::<MlDsa87>(),
        }
    }
}

/// Errors that a caller can act on.
#[derive(Debug, PartialEq, Eq)]
pub enum WalletError {
    /// The seed is not 32 bytes.
    SeedLength,
    /// The digest is not 32 bytes.
    DigestLength,
    /// Unknown parameter set.
    ParameterSet,
    /// The signature could not be produced.
    Signing,
}

/// Derives the public key from a seed. Deterministic by construction.
pub fn public_key(seed: &[u8], parameter_set: ParameterSet) -> Result<Vec<u8>, WalletError> {
    if seed.len() != SEED_LEN {
        return Err(WalletError::SeedLength);
    }

    let mut out = vec![0u8; parameter_set.public_key_len()];
    match parameter_set {
        ParameterSet::MlDsa44 => public_key_from_seed::<MlDsa44>(seed, &mut out),
        ParameterSet::MlDsa65 => public_key_from_seed::<MlDsa65>(seed, &mut out),
        ParameterSet::MlDsa87 => public_key_from_seed::<MlDsa87>(seed, &mut out),
    }
    .map_err(|_| WalletError::SeedLength)?;

    Ok(out)
}

/// `keccak256(public_key)`, the value the vault stores instead of the key.
pub fn public_key_hash(seed: &[u8], parameter_set: ParameterSet) -> Result<[u8; 32], WalletError> {
    let key = public_key(seed, parameter_set)?;
    Ok(Keccak256::digest(&key).into())
}

/// Signs a 32-byte digest with the context the vault verifies.
///
/// Deterministic (FIPS 204, `rnd = 0`): the same seed and digest always produce the same
/// bytes, so a signed request can be reproduced in an audit.
pub fn sign_digest(
    seed: &[u8],
    digest: &[u8],
    parameter_set: ParameterSet,
) -> Result<Vec<u8>, WalletError> {
    if seed.len() != SEED_LEN {
        return Err(WalletError::SeedLength);
    }
    if digest.len() != 32 {
        return Err(WalletError::DigestLength);
    }

    let mut out = vec![0u8; parameter_set.signature_len()];
    match parameter_set {
        ParameterSet::MlDsa44 => {
            sign_deterministic::<MlDsa44>(seed, digest, CONTEXT_VAULT, &mut out)
        }
        ParameterSet::MlDsa65 => {
            sign_deterministic::<MlDsa65>(seed, digest, CONTEXT_VAULT, &mut out)
        }
        ParameterSet::MlDsa87 => {
            sign_deterministic::<MlDsa87>(seed, digest, CONTEXT_VAULT, &mut out)
        }
    }
    .map_err(|error| match error {
        Error::Signing => WalletError::Signing,
        _ => WalletError::Signing,
    })?;

    Ok(out)
}

/// Verifies that `signature` is valid for `digest` under `key`, with the vault context.
///
/// The same routine the on-chain verifier runs, exposed so the browser demo can prove the
/// round trip without a second implementation.
pub fn verify_signature(
    parameter_set: ParameterSet,
    public_key: &[u8],
    signature: &[u8],
    digest: &[u8],
) -> Result<(), WalletError> {
    if digest.len() != 32 {
        return Err(WalletError::DigestLength);
    }
    let mut digest_bytes = [0u8; 32];
    digest_bytes.copy_from_slice(digest);

    match parameter_set {
        ParameterSet::MlDsa44 => {
            verify_digest::<MlDsa44>(public_key, signature, &digest_bytes, CONTEXT_VAULT)
        }
        ParameterSet::MlDsa65 => {
            verify_digest::<MlDsa65>(public_key, signature, &digest_bytes, CONTEXT_VAULT)
        }
        ParameterSet::MlDsa87 => {
            verify_digest::<MlDsa87>(public_key, signature, &digest_bytes, CONTEXT_VAULT)
        }
    }
    .map_err(|_| WalletError::Signing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqcc_ml_dsa::{verify_digest, MlDsa44, MlDsa65, MlDsa87};

    const SEED: [u8; 32] = [7u8; 32];
    const DIGEST: [u8; 32] = [9u8; 32];

    /// The DoD of task 4.5: a signature made by the wallet is accepted by the verifier.
    #[test]
    fn signature_verifies_for_every_parameter_set() {
        for set in [
            ParameterSet::MlDsa44,
            ParameterSet::MlDsa65,
            ParameterSet::MlDsa87,
        ] {
            let key = public_key(&SEED, set).unwrap();
            let signature = sign_digest(&SEED, &DIGEST, set).unwrap();

            match set {
                ParameterSet::MlDsa44 => {
                    verify_digest::<MlDsa44>(&key, &signature, &DIGEST, CONTEXT_VAULT).unwrap()
                }
                ParameterSet::MlDsa65 => {
                    verify_digest::<MlDsa65>(&key, &signature, &DIGEST, CONTEXT_VAULT).unwrap()
                }
                ParameterSet::MlDsa87 => {
                    verify_digest::<MlDsa87>(&key, &signature, &DIGEST, CONTEXT_VAULT).unwrap()
                }
            }
        }
    }

    #[test]
    fn signature_is_bound_to_the_context() {
        let key = public_key(&SEED, ParameterSet::MlDsa44).unwrap();
        let signature = sign_digest(&SEED, &DIGEST, ParameterSet::MlDsa44).unwrap();

        assert!(verify_digest::<MlDsa44>(&key, &signature, &DIGEST, b"other").is_err());
    }

    #[test]
    fn signature_is_bound_to_the_digest() {
        let key = public_key(&SEED, ParameterSet::MlDsa44).unwrap();
        let signature = sign_digest(&SEED, &DIGEST, ParameterSet::MlDsa44).unwrap();

        assert!(verify_digest::<MlDsa44>(&key, &signature, &[8u8; 32], CONTEXT_VAULT).is_err());
    }

    #[test]
    fn signing_is_deterministic() {
        let first = sign_digest(&SEED, &DIGEST, ParameterSet::MlDsa44).unwrap();
        let second = sign_digest(&SEED, &DIGEST, ParameterSet::MlDsa44).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn key_hash_matches_the_key() {
        let key = public_key(&SEED, ParameterSet::MlDsa65).unwrap();
        let hash = public_key_hash(&SEED, ParameterSet::MlDsa65).unwrap();
        assert_eq!(hash.as_slice(), Keccak256::digest(&key).as_slice());
    }

    #[test]
    fn rejects_wrong_lengths() {
        assert_eq!(
            public_key(&[0u8; 31], ParameterSet::MlDsa44),
            Err(WalletError::SeedLength)
        );
        assert_eq!(
            sign_digest(&SEED, &[0u8; 31], ParameterSet::MlDsa44),
            Err(WalletError::DigestLength)
        );
    }

    #[test]
    fn parameter_numbers_round_trip() {
        for number in [44u16, 65, 87] {
            let set = ParameterSet::from_number(number).unwrap();
            assert_eq!(set.number(), number);
        }
        assert!(ParameterSet::from_number(99).is_none());
    }
}
