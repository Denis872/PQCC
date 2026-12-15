// Signs a digest with the browser wasm signer and prints the same JSON as the CLI.
//
// Usage: node wallet/sign.mjs --param 44 --seed <32 bytes hex> --digest <32 bytes hex>
//
// It exists so the end-to-end scenario can run with the wallet's own wasm instead of the
// native CLI. If a signature made here verifies on chain, the page's code path works.

import { readFile } from 'node:fs/promises';

const args = process.argv.slice(2);
const options = { param: '44', seed: '', digest: '' };
for (let i = 0; i < args.length; i += 2) {
  const key = args[i].replace(/^--/, '');
  options[key] = args[i + 1];
}

function parseHex(value, what) {
  const clean = String(value || '').replace(/^0x/, '').trim();
  if (clean.length !== 64) throw new Error(`${what} must be 32 bytes of hex`);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

const path = new URL('./demo/pqcc_wallet.wasm', import.meta.url);
const { instance } = await WebAssembly.instantiate(await readFile(path), {});
const e = instance.exports;

const memory = () => new Uint8Array(e.memory.buffer);
const seed = parseHex(options.seed, 'seed');
const digest = parseHex(options.digest, 'digest');
const param = Number(options.param);

memory().set(seed, e.pq_seed_offset());
memory().set(digest, e.pq_digest_offset());

const keyLength = e.pq_public_key(param);
if (keyLength < 0) throw new Error(`public key failed: ${keyLength}`);
const hashLength = e.pq_key_hash(param);
if (hashLength !== 32) throw new Error(`key hash failed: ${hashLength}`);
const signatureLength = e.pq_sign(param);
if (signatureLength < 0) throw new Error(`sign failed: ${signatureLength}`);

const view = memory();
const key = view.slice(e.pq_public_key_offset(), e.pq_public_key_offset() + keyLength);
const hash = view.slice(e.pq_key_hash_offset(), e.pq_key_hash_offset() + 32);
const signature = view.slice(e.pq_signature_offset(), e.pq_signature_offset() + signatureLength);
e.pq_zeroize();

console.log(JSON.stringify({
  param,
  public_key: '0x' + toHex(key),
  pk_hash: '0x' + toHex(hash),
  signature: '0x' + toHex(signature),
}));
