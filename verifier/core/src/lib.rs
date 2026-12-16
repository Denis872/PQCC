//! ML-DSA (FIPS 204) shared by the on-chain verifier, the wallet and the CLI.
//!
//! One implementation, three parameter sets: ML-DSA-44, ML-DSA-65 and ML-DSA-87.
//! The crate is generic over the parameter set on purpose:
//!
//! - a verifier build instantiates one parameter set, so the compiled WebAssembly
//!   contains the code for that set only;
//! - tests instantiate all three sets from one binary, which is what makes the
//!   known-answer vectors meaningful.
//!
//! Verification is the only operation needed on chain. Signing lives behind the
//! `sign` feature and is compiled into the wallet and the CLI, never into the
//! verifier contract.
//!
//! # FIPS 204 modes
//!
//! ML-DSA has four modes; this crate implements the one the project uses:
//! the **pure** mode, with an optional context string, over the full message.
//! Hash-based (pre-hash) modes are not exposed: PQCC signs a domain-separated
//! 32-byte digest, which is a message, not a pre-hash.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "sign")] {
//! use ml_dsa::MlDsa65;
//!
//! let seed = [7u8; 32];
//! let mut public_key = [0u8; 1952];
//! pqcc_ml_dsa::public_key_from_seed::<MlDsa65>(&seed, &mut public_key).unwrap();
//!
//! let mut signature = [0u8; 3309];
//! pqcc_ml_dsa::sign_deterministic::<MlDsa65>(&seed, b"intent", b"PQCC/v1/vault", &mut signature).unwrap();
//! pqcc_ml_dsa::verify::<MlDsa65>(&public_key, &signature, b"intent", b"PQCC/v1/vault").unwrap();
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::convert::TryFrom;
use core::fmt;

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, Seed, Signature, SigningKey, VerifyingKey,
};

/// Parameter sets, re-exported so a caller does not depend on `ml-dsa` directly.
pub use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

/// Trait bound for a parameter set, re-exported for generic callers.
pub use ml_dsa::MlDsaParams;

/// Maximum context string length accepted by FIPS 204 (one byte of length).
pub const MAX_CONTEXT_LEN: usize = 255;

/// Length of the seed that deterministic key generation expands (FIPS 204, ξ).
pub const SEED_LEN: usize = 32;

/// FIPS 204 context string for vault withdrawal authorization.
///
/// The vault signs a domain-separated digest that already binds the chain, the
/// vault address and the nonce. The context string separates this use of ML-DSA
/// from any other: a signature made for a vote or a batch can never verify as a
/// withdrawal, even with the same key. See `docs/crypto-spec.md`, context tags.
pub const CONTEXT_VAULT: &[u8] = b"vault";

/// Errors returned by this crate.
///
/// Lengths are part of the error because a wrong length is the most common
/// integration mistake, and a caller should see which number was expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The public key has the wrong length for the parameter set.
    PublicKeyLength {
        /// Expected length in bytes.
        expected: usize,
    },
    /// The signature has the wrong length for the parameter set.
    SignatureLength {
        /// Expected length in bytes.
        expected: usize,
    },
    /// The seed has the wrong length.
    SeedLength {
        /// Expected length in bytes.
        expected: usize,
    },
    /// The context string is longer than 255 bytes.
    ContextTooLong,
    /// The signature bytes are not a valid ML-DSA encoding.
    MalformedSignature,
    /// The signature is well formed but does not verify.
    InvalidSignature,
    /// Signing failed: the rejection sampling loop did not converge.
    #[cfg(feature = "sign")]
    Signing,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicKeyLength { expected } => {
                write!(f, "public key must be {expected} bytes")
            }
            Self::SignatureLength { expected } => {
                write!(f, "signature must be {expected} bytes")
            }
            Self::SeedLength { expected } => write!(f, "seed must be {expected} bytes"),
            Self::ContextTooLong => write!(f, "context must be at most {MAX_CONTEXT_LEN} bytes"),
            Self::MalformedSignature => f.write_str("signature encoding is invalid"),
            Self::InvalidSignature => f.write_str("signature does not verify"),
            #[cfg(feature = "sign")]
            Self::Signing => f.write_str("signing failed"),
        }
    }
}

/// Encoded public key length for a parameter set, in bytes.
#[must_use]
pub fn public_key_len<P: MlDsaParams>() -> usize {
    core::mem::size_of::<EncodedVerifyingKey<P>>()
}

/// Encoded signature length for a parameter set, in bytes.
#[must_use]
pub fn signature_len<P: MlDsaParams>() -> usize {
    core::mem::size_of::<EncodedSignature<P>>()
}

/// Verifies an ML-DSA signature over a message.
///
/// # Errors
///
/// Returns an error when a length is wrong, the context is too long, the
/// signature encoding is invalid, or the signature does not verify.
pub fn verify<P: MlDsaParams>(
    public_key: &[u8],
    signature: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<(), Error> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }

    let encoded_key =
        EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| Error::PublicKeyLength {
            expected: public_key_len::<P>(),
        })?;
    let encoded_signature =
        EncodedSignature::<P>::try_from(signature).map_err(|_| Error::SignatureLength {
            expected: signature_len::<P>(),
        })?;

    let signature = Signature::<P>::decode(&encoded_signature).ok_or(Error::MalformedSignature)?;
    let key = VerifyingKey::<P>::decode(&encoded_key);

    if key.verify_with_context(message, context, &signature) {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

/// Verifies a signature over a 32-byte digest.
///
/// The vault signs a domain-separated digest rather than a message, so this is
/// the entry point the on-chain verifier uses. It is the same operation as
/// [`verify`] with a 32-byte message; the separate name exists so the call site
/// says what the value is.
///
/// # Errors
///
/// Same conditions as [`verify`].
pub fn verify_digest<P: MlDsaParams>(
    public_key: &[u8],
    signature: &[u8],
    digest: &[u8; 32],
    context: &[u8],
) -> Result<(), Error> {
    verify::<P>(public_key, signature, digest, context)
}

/// Derives the public key from a 32-byte seed (FIPS 204, `ML-DSA.KeyGen_internal`).
///
/// The derivation is deterministic: the same seed always yields the same key
/// pair, which is what lets a wallet back up 32 bytes instead of a multi-kilobyte
/// secret key.
///
/// # Errors
///
/// Returns [`Error::SeedLength`] when the seed is not 32 bytes, and
/// [`Error::PublicKeyLength`] when the output buffer has the wrong size.
pub fn public_key_from_seed<P: MlDsaParams>(
    seed: &[u8],
    public_key_out: &mut [u8],
) -> Result<(), Error> {
    if public_key_out.len() != public_key_len::<P>() {
        return Err(Error::PublicKeyLength {
            expected: public_key_len::<P>(),
        });
    }

    #[cfg_attr(not(feature = "sign"), allow(unused_mut))]
    let mut seed = Seed::try_from(seed).map_err(|_| Error::SeedLength { expected: SEED_LEN })?;
    let signing_key = SigningKey::<P>::from_seed(&seed);
    #[cfg(feature = "sign")]
    zeroize::Zeroize::zeroize(&mut seed);
    public_key_out.copy_from_slice(signing_key.verifying_key().encode().as_slice());
    Ok(())
}

/// Signs a message deterministically with the key derived from a 32-byte seed.
///
/// Deterministic signing (FIPS 204, `rnd = 0`) is used because a wallet that
/// signs the same digest twice must produce the same bytes: that makes on-chain
/// tests and audit traces reproducible. Randomised signing is available upstream
/// but is not exposed here on purpose.
///
/// # Errors
///
/// Returns [`Error::SeedLength`], [`Error::SignatureLength`],
/// [`Error::ContextTooLong`], or [`Error::Signing`] when rejection sampling
/// fails.
#[cfg(feature = "sign")]
pub fn sign_deterministic<P: MlDsaParams>(
    seed: &[u8],
    message: &[u8],
    context: &[u8],
    signature_out: &mut [u8],
) -> Result<(), Error> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }
    if signature_out.len() != signature_len::<P>() {
        return Err(Error::SignatureLength {
            expected: signature_len::<P>(),
        });
    }

    let mut seed = Seed::try_from(seed).map_err(|_| Error::SeedLength { expected: SEED_LEN })?;
    let signing_key = SigningKey::<P>::from_seed(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    let signature = signing_key
        .expanded_key()
        .sign_deterministic(message, context)
        .map_err(|_| Error::Signing)?;
    signature_out.copy_from_slice(signature.encode().as_slice());
    Ok(())
}
