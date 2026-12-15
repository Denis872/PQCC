// Smoke test for the browser ABI, run with: node smoke.mjs
//
// It instantiates the same wasm the page loads and walks the same calls, so a broken
// ABI is caught without a browser.

import { readFile } from 'node:fs/promises';

const path = new URL('./pqcc_wallet.wasm', import.meta.url);
const bytes = await readFile(path);
const { instance } = await WebAssembly.instantiate(bytes, {});
const e = instance.exports;

if (!e.memory) throw new Error('no memory export');

const memory = () => new Uint8Array(e.memory.buffer);

function write(offset, data) {
  memory().set(data, offset);
}

function read(offset, length) {
  return memory().slice(offset, offset + length);
}

const seed = new Uint8Array(32).fill(7);
const digest = new Uint8Array(32).fill(9);
write(e.pq_seed_offset(), seed);
write(e.pq_digest_offset(), digest);

for (const param of [44, 65, 87]) {
  const keyLength = e.pq_public_key(param);
  if (keyLength < 0) throw new Error(`public key failed for ${param}: ${keyLength}`);
  const hashLength = e.pq_key_hash(param);
  if (hashLength !== 32) throw new Error(`key hash failed for ${param}: ${hashLength}`);
  const signatureLength = e.pq_sign(param);
  if (signatureLength < 0) throw new Error(`sign failed for ${param}: ${signatureLength}`);

  const verdict = e.pq_verify(param, keyLength, signatureLength);
  if (verdict !== 0) throw new Error(`verify failed for ${param}: ${verdict}`);

  // Return codes are not enough: an offset bug once returned success while the caller read
  // zeros. Assert the bytes the page would display.
  const key = read(e.pq_public_key_offset(), keyLength);
  const hash = read(e.pq_key_hash_offset(), 32);
  const signature = read(e.pq_signature_offset(), signatureLength);
  const allZero = (bytes) => bytes.every((byte) => byte === 0);
  if (allZero(key)) throw new Error(`public key is empty for ${param}`);
  if (allZero(hash)) throw new Error(`key hash is empty for ${param}`);
  if (allZero(signature)) throw new Error(`signature is empty for ${param}`);

  console.log(`ML-DSA-${param}: key ${keyLength} B, signature ${signatureLength} B, verify ok`);
}

// Tampering must be detected, otherwise the demo proves nothing.
memory()[e.pq_digest_offset()] ^= 0xff;
const verdict = e.pq_verify(44, 1312, 2420);
if (verdict !== 1) throw new Error(`tampered digest was not rejected: ${verdict}`);
console.log('tampered digest: rejected');

e.pq_zeroize();
const zeroSeed = read(e.pq_seed_offset(), 32);
if (!zeroSeed.every((b) => b === 0)) throw new Error('pq_zeroize did not wipe seed');
console.log('zeroize: ok');
