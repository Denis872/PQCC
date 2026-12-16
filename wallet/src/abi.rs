//! Hand-rolled WASM ABI, so the signer works in a browser without a bundler.
//!
//! There is one linear buffer and five calls: the caller writes the seed and the digest
//! into known offsets, asks for a public key, a key hash or a signature, and reads the
//! result back. `pq_verify` closes the loop: it checks a signature against the digest in
//! the same buffer, so the demo can prove the round trip in the browser.
//!
//! ```text
//! const mem = new Uint8Array(instance.exports.memory.buffer);
//! mem.set(seed, instance.exports.pq_seed_offset());
//! mem.set(digest, instance.exports.pq_digest_offset());
//! const len = instance.exports.pq_sign(44);
//! const signature = mem.slice(instance.exports.pq_signature_offset(), instance.exports.pq_signature_offset() + len);
//! ```
//!
//! The module is single-threaded and stateless between calls: the caller writes the buffer,
//! makes one call, reads the result. That is why a `static mut` buffer is acceptable here
//! and why the unsafe blocks are as small as they can be.

use super::{public_key, public_key_hash, sign_digest, verify_signature, ParameterSet};
use core::ptr::addr_of_mut;
use zeroize::Zeroize;

const BUFFER_LEN: usize = 16_384;

/// Seed goes here.
pub const SEED_OFFSET: usize = 0;
/// Digest goes here.
pub const DIGEST_OFFSET: usize = 32;
/// Public key is written here.
pub const KEY_OFFSET: usize = 64;
/// Key hash is written here.
pub const HASH_OFFSET: usize = KEY_OFFSET + 2_592;
/// Signature is written here.
pub const SIGNATURE_OFFSET: usize = HASH_OFFSET + 32;

static mut BUFFER: [u8; BUFFER_LEN] = [0u8; BUFFER_LEN];

/// Address of the buffer inside linear memory. The exported offsets are absolute, so a
/// JavaScript caller can use them directly with `new Uint8Array(memory.buffer)`.
fn base() -> u32 {
    addr_of_mut!(BUFFER) as u32
}

fn buffer() -> &'static mut [u8] {
    // Single-threaded module: the caller uses one buffer and one call at a time.
    unsafe { core::slice::from_raw_parts_mut(addr_of_mut!(BUFFER) as *mut u8, BUFFER_LEN) }
}

fn seed(buf: &[u8]) -> &[u8] {
    &buf[SEED_OFFSET..SEED_OFFSET + 32]
}

fn digest(buf: &[u8]) -> &[u8] {
    &buf[DIGEST_OFFSET..DIGEST_OFFSET + 32]
}

#[no_mangle]
pub extern "C" fn pq_seed_offset() -> u32 {
    base() + SEED_OFFSET as u32
}

#[no_mangle]
pub extern "C" fn pq_digest_offset() -> u32 {
    base() + DIGEST_OFFSET as u32
}

#[no_mangle]
pub extern "C" fn pq_public_key_offset() -> u32 {
    base() + KEY_OFFSET as u32
}

#[no_mangle]
pub extern "C" fn pq_key_hash_offset() -> u32 {
    base() + HASH_OFFSET as u32
}

#[no_mangle]
pub extern "C" fn pq_signature_offset() -> u32 {
    base() + SIGNATURE_OFFSET as u32
}

fn parse_param(parameter_set: u32) -> Option<ParameterSet> {
    u16::try_from(parameter_set)
        .ok()
        .and_then(ParameterSet::from_number)
}

/// Writes the public key into the buffer and returns its length, or a negative error.
#[no_mangle]
pub extern "C" fn pq_public_key(parameter_set: u32) -> i32 {
    let Some(set) = parse_param(parameter_set) else {
        return -1;
    };
    let buf = buffer();
    let key = match public_key(seed(buf), set) {
        Ok(key) => key,
        Err(_) => return -2,
    };
    buf[KEY_OFFSET..KEY_OFFSET + key.len()].copy_from_slice(&key);
    key.len() as i32
}

/// Writes `keccak256(public_key)` and returns 32, or a negative error.
#[no_mangle]
pub extern "C" fn pq_key_hash(parameter_set: u32) -> i32 {
    let Some(set) = parse_param(parameter_set) else {
        return -1;
    };
    let buf = buffer();
    let hash = match public_key_hash(seed(buf), set) {
        Ok(hash) => hash,
        Err(_) => return -2,
    };
    buf[HASH_OFFSET..HASH_OFFSET + 32].copy_from_slice(&hash);
    32
}

/// Writes the signature over the digest and returns its length, or a negative error.
#[no_mangle]
pub extern "C" fn pq_sign(parameter_set: u32) -> i32 {
    let Some(set) = parse_param(parameter_set) else {
        return -1;
    };
    let buf = buffer();
    let signature = match sign_digest(seed(buf), digest(buf), set) {
        Ok(signature) => signature,
        Err(_) => return -2,
    };
    buf[SIGNATURE_OFFSET..SIGNATURE_OFFSET + signature.len()].copy_from_slice(&signature);
    signature.len() as i32
}

/// Verifies the key and signature in the buffer against the digest in the buffer.
/// Returns 0 when valid, 1 when not, and a negative number on bad input.
#[no_mangle]
pub extern "C" fn pq_verify(parameter_set: u32, key_len: u32, signature_len: u32) -> i32 {
    let Some(set) = parse_param(parameter_set) else {
        return -1;
    };
    let key_len = key_len as usize;
    let signature_len = signature_len as usize;
    if key_len > 2_592 || signature_len > 4_627 {
        return -1;
    }

    let buf = buffer();
    let key = &buf[KEY_OFFSET..KEY_OFFSET + key_len];
    let signature = &buf[SIGNATURE_OFFSET..SIGNATURE_OFFSET + signature_len];

    match verify_signature(set, key, signature, digest(buf)) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Wipes the shared linear memory buffer (including `seed` and `digest`) after signing.
#[no_mangle]
pub extern "C" fn pq_zeroize() {
    buffer().zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    /// The ABI shares one static buffer, exactly like the wasm module. Tests run in
    /// parallel by default, so they must take turns or they overwrite each other.
    static LOCK: Mutex<()> = Mutex::new(());

    fn serialised() -> MutexGuard<'static, ()> {
        LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn prepare(seed_bytes: [u8; 32], digest_bytes: [u8; 32]) -> &'static mut [u8] {
        let buf = buffer();
        buf[SEED_OFFSET..SEED_OFFSET + 32].copy_from_slice(&seed_bytes);
        buf[DIGEST_OFFSET..DIGEST_OFFSET + 32].copy_from_slice(&digest_bytes);
        buf
    }

    #[test]
    fn sign_then_verify_round_trips() {
        let _guard = serialised();
        prepare([7u8; 32], [9u8; 32]);
        let key_len = pq_public_key(44);
        let signature_len = pq_sign(44);
        assert!(key_len > 0 && signature_len > 0);
        assert_eq!(pq_verify(44, key_len as u32, signature_len as u32), 0);
    }

    #[test]
    fn tampering_with_the_digest_fails_verification() {
        let _guard = serialised();
        prepare([7u8; 32], [9u8; 32]);
        let key_len = pq_public_key(44) as u32;
        let signature_len = pq_sign(44) as u32;

        let buf = buffer();
        buf[DIGEST_OFFSET] ^= 0xff;

        assert_eq!(pq_verify(44, key_len, signature_len), 1);
    }

    #[test]
    fn key_hash_is_written() {
        let _guard = serialised();
        prepare([7u8; 32], [9u8; 32]);
        assert_eq!(pq_key_hash(44), 32);
        let buf = buffer();
        let expected = public_key_hash(&[7u8; 32], ParameterSet::MlDsa44).unwrap();
        assert_eq!(&buf[HASH_OFFSET..HASH_OFFSET + 32], &expected[..]);
    }

    #[test]
    fn unknown_parameter_set_is_rejected() {
        let _guard = serialised();
        prepare([7u8; 32], [9u8; 32]);
        assert_eq!(pq_public_key(99), -1);
        assert_eq!(pq_sign(99), -1);
        assert_eq!(pq_verify(99, 0, 0), -1);
        assert_eq!(pq_public_key((1 << 16) + 44), -1);
        assert_eq!(pq_key_hash((1 << 16) + 44), -1);
        assert_eq!(pq_sign((1 << 16) + 44), -1);
        assert_eq!(pq_verify((1 << 16) + 44, 0, 0), -1);
    }

    #[test]
    fn zeroize_clears_seed_and_outputs() {
        let _guard = serialised();
        let buf = prepare([7u8; 32], [9u8; 32]);
        assert!(pq_public_key(44) > 0);
        assert_eq!(pq_key_hash(44), 32);
        assert!(pq_sign(44) > 0);

        pq_zeroize();
        assert!(buf.iter().all(|&b| b == 0));
    }
}
