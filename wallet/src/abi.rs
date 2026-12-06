//! Hand-rolled WASM ABI, so the signer works in a browser without a bundler.
//!
//! There is one linear buffer and three calls: the caller writes the seed and the digest
//! into known offsets, asks for a public key, a key hash or a signature, and reads the
//! result back from another offset. No allocator, no wasm-bindgen, no serialization.
//!
//! ```text
//! const mem = new Uint8Array(instance.exports.memory.buffer);
//! mem.set(seed, instance.exports.pq_seed_offset());
//! mem.set(digest, instance.exports.pq_digest_offset());
//! const len = instance.exports.pq_sign(44);
//! const signature = mem.slice(instance.exports.pq_signature_offset(), instance.exports.pq_signature_offset() + len);
//! ```

use super::{public_key, public_key_hash, sign_digest, ParameterSet};
use core::ptr::addr_of_mut;

const BUFFER_LEN: usize = 16_384;

/// Seed goes here.
const SEED_OFFSET: usize = 0;
/// Digest goes here.
const DIGEST_OFFSET: usize = 32;
/// Public key is written here.
const KEY_OFFSET: usize = 64;
/// Key hash is written here.
const HASH_OFFSET: usize = KEY_OFFSET + 2_592;
/// Signature is written here.
const SIGNATURE_OFFSET: usize = HASH_OFFSET + 32;

static mut BUFFER: [u8; BUFFER_LEN] = [0u8; BUFFER_LEN];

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
    SEED_OFFSET as u32
}

#[no_mangle]
pub extern "C" fn pq_digest_offset() -> u32 {
    DIGEST_OFFSET as u32
}

#[no_mangle]
pub extern "C" fn pq_public_key_offset() -> u32 {
    KEY_OFFSET as u32
}

#[no_mangle]
pub extern "C" fn pq_key_hash_offset() -> u32 {
    HASH_OFFSET as u32
}

#[no_mangle]
pub extern "C" fn pq_signature_offset() -> u32 {
    SIGNATURE_OFFSET as u32
}

/// Writes the public key into the buffer and returns its length, or a negative error.
#[no_mangle]
pub extern "C" fn pq_public_key(parameter_set: u32) -> i32 {
    let Some(set) = ParameterSet::from_number(parameter_set as u16) else {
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
    let Some(set) = ParameterSet::from_number(parameter_set as u16) else {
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
    let Some(set) = ParameterSet::from_number(parameter_set as u16) else {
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
