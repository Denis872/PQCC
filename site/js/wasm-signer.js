// Browser + Node WASM wrapper for pqcc_wallet.wasm (ML-DSA-44 / 65 / 87).
// Strictly keeps seeds volatile and calls pq_zeroize() after every operation.

import { bytesToHex, hexToBytes, isHex, keccak256Hex, normalizeHex } from './eth.js';

export const PARAM_SPECS = {
  44: { param: 44, name: 'ML-DSA-44', pkBytes: 1312, sigBytes: 2420, gasEstimate: '~374k' },
  65: { param: 65, name: 'ML-DSA-65', pkBytes: 1952, sigBytes: 3309, gasEstimate: '~559k' },
  87: { param: 87, name: 'ML-DSA-87', pkBytes: 2592, sigBytes: 4627, gasEstimate: '~856k' },
};

export function inferParamFromLengths(pkBytes, sigBytes = null) {
  for (const spec of Object.values(PARAM_SPECS)) {
    if (pkBytes === spec.pkBytes && (sigBytes === null || sigBytes === spec.sigBytes)) {
      return spec.param;
    }
  }
  return null;
}

export function generateRandomSeedHex() {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  const hex = bytesToHex(buf);
  buf.fill(0);
  return hex;
}

async function computeSha256Hex(buffer) {
  if (!globalThis.crypto?.subtle) return null;
  const digest = await globalThis.crypto.subtle.digest('SHA-256', buffer);
  return bytesToHex(new Uint8Array(digest));
}

export class WasmSigner {
  constructor(instance, sha256 = null, source = 'wasm') {
    this.instance = instance;
    this.exports = instance.exports;
    this.sha256 = sha256;
    this.source = source;
    this.offsets = {
      seed: this.exports.pq_seed_offset(),
      digest: this.exports.pq_digest_offset(),
      pk: this.exports.pq_public_key_offset(),
      hash: this.exports.pq_key_hash_offset(),
      sig: this.exports.pq_signature_offset(),
    };
  }

  static async fromBytes(bytes, source = 'bytes') {
    const raw = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const { instance } = await WebAssembly.instantiate(raw, {});
    const sha256 = await computeSha256Hex(raw);
    return new WasmSigner(instance, sha256, source);
  }

  static async load(url = './wasm/pqcc_wallet.wasm') {
    let bytes;
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`Failed to fetch WASM signer (${response.status})`);
    }
    bytes = new Uint8Array(await response.arrayBuffer());
    return WasmSigner.fromBytes(bytes, url);
  }

  #mem() {
    return new Uint8Array(this.exports.memory.buffer);
  }

  zeroize() {
    this.exports.pq_zeroize();
  }

  isZeroized() {
    const seedSlice = this.#mem().slice(this.offsets.seed, this.offsets.seed + 32);
    return seedSlice.every((b) => b === 0);
  }

  derivePublicKey(seedHex, param = 44) {
    const spec = PARAM_SPECS[Number(param)];
    if (!spec) throw new Error(`Unsupported ML-DSA parameter set: ${param}`);
    if (!isHex(seedHex, 32)) throw new Error('Seed must be exactly 32 bytes of hex');

    const seedBytes = hexToBytes(seedHex);
    try {
      this.#mem().set(seedBytes, this.offsets.seed);
      const pkLen = this.exports.pq_public_key(spec.param);
      if (pkLen < 0) throw new Error(`pq_public_key failed (${pkLen})`);
      const hashLen = this.exports.pq_key_hash(spec.param);
      if (hashLen !== 32) throw new Error(`pq_key_hash failed (${hashLen})`);

      const mem = this.#mem();
      const publicKey = mem.slice(this.offsets.pk, this.offsets.pk + pkLen);
      const pkHash = mem.slice(this.offsets.hash, this.offsets.hash + 32);

      return {
        param: spec.param,
        publicKey: bytesToHex(publicKey),
        pkHash: bytesToHex(pkHash),
        publicKeyBytes: pkLen,
      };
    } finally {
      seedBytes.fill(0);
      this.zeroize();
    }
  }

  signDigest(seedHex, digestHex, param = 44) {
    const spec = PARAM_SPECS[Number(param)];
    if (!spec) throw new Error(`Unsupported ML-DSA parameter set: ${param}`);
    if (!isHex(seedHex, 32)) throw new Error('Seed must be exactly 32 bytes of hex');
    if (!isHex(digestHex, 32)) throw new Error('Digest must be exactly 32 bytes of hex');

    const seedBytes = hexToBytes(seedHex);
    const digestBytes = hexToBytes(digestHex);
    try {
      const mem = this.#mem();
      mem.set(seedBytes, this.offsets.seed);
      mem.set(digestBytes, this.offsets.digest);

      const pkLen = this.exports.pq_public_key(spec.param);
      if (pkLen < 0) throw new Error(`pq_public_key failed (${pkLen})`);
      const hashLen = this.exports.pq_key_hash(spec.param);
      if (hashLen !== 32) throw new Error(`pq_key_hash failed (${hashLen})`);
      const sigLen = this.exports.pq_sign(spec.param);
      if (sigLen < 0) throw new Error(`pq_sign failed (${sigLen})`);

      const check = this.exports.pq_verify(spec.param, pkLen, sigLen);
      if (check !== 0) throw new Error(`Self-verification failed (${check})`);

      const view = this.#mem();
      const publicKey = view.slice(this.offsets.pk, this.offsets.pk + pkLen);
      const pkHash = view.slice(this.offsets.hash, this.offsets.hash + 32);
      const signature = view.slice(this.offsets.sig, this.offsets.sig + sigLen);

      return {
        param: spec.param,
        digest: `0x${normalizeHex(digestHex)}`,
        publicKey: bytesToHex(publicKey),
        pkHash: bytesToHex(pkHash),
        signature: bytesToHex(signature),
        publicKeyBytes: pkLen,
        signatureBytes: sigLen,
      };
    } finally {
      seedBytes.fill(0);
      digestBytes.fill(0);
      this.zeroize();
    }
  }

  verifySignature({ param = null, publicKeyHex, signatureHex, digestHex }) {
    if (!isHex(digestHex, 32)) {
      return { valid: false, reason: 'Digest must be 32 bytes' };
    }
    if (!isHex(publicKeyHex) || !isHex(signatureHex)) {
      return { valid: false, reason: 'Public key and signature must be valid hex' };
    }
    const pkBytes = hexToBytes(publicKeyHex);
    const sigBytes = hexToBytes(signatureHex);
    const detected = param ? Number(param) : inferParamFromLengths(pkBytes.length, sigBytes.length);
    const spec = PARAM_SPECS[detected];
    if (!spec) {
      return {
        valid: false,
        reason: `Length mismatch (${pkBytes.length}B key / ${sigBytes.length}B sig does not match ML-DSA-44/65/87)`,
      };
    }
    if (pkBytes.length !== spec.pkBytes || sigBytes.length !== spec.sigBytes) {
      return {
        valid: false,
        reason: `Expected ${spec.pkBytes}B key and ${spec.sigBytes}B sig for ${spec.name}`,
      };
    }

    const digestBytes = hexToBytes(digestHex);
    try {
      const mem = this.#mem();
      mem.set(digestBytes, this.offsets.digest);
      mem.set(pkBytes, this.offsets.pk);
      mem.set(sigBytes, this.offsets.sig);
      const verdict = this.exports.pq_verify(spec.param, pkBytes.length, sigBytes.length);
      const pkHash = keccak256Hex(pkBytes);
      return {
        valid: verdict === 0,
        param: spec.param,
        pkHash,
        reason: verdict === 0 ? 'Verified via Stylus core WASM' : `Verification rejected (code ${verdict})`,
      };
    } finally {
      digestBytes.fill(0);
      this.zeroize();
    }
  }
}

export function buildSignatureBundle({
  chainId,
  vault,
  action,
  targetId = null,
  digest,
  param,
  summary = {},
  entries = [],
}) {
  return {
    schema: 'pqcc/quorum-bundle/v1',
    createdAt: new Date().toISOString(),
    chainId: Number(chainId),
    vault,
    action,
    targetId,
    digest,
    param: Number(param),
    summary,
    signatures: entries.map((e) => ({
      role: e.role || 'signer',
      label: e.label || '',
      param: Number(e.param || param),
      pk_hash: e.pkHash || e.pk_hash,
      public_key: e.publicKey || e.public_key,
      signature: e.signature,
    })),
  };
}

export function extractSignaturesFromJson(rawJson) {
  const parsed = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('JSON must be an object or bundle');
  }
  // Support:
  // 1. pqcc/quorum-bundle/v1 ({ signatures: [...] })
  // 2. wallet/sign.mjs single output ({ param, public_key, pk_hash, signature })
  // 3. camelCase single object ({ param, publicKey, pkHash, signature })
  if (Array.isArray(parsed.signatures)) {
    return {
      meta: {
        schema: parsed.schema || 'pqcc/quorum-bundle/v1',
        chainId: parsed.chainId ?? null,
        vault: parsed.vault ?? null,
        action: parsed.action ?? null,
        targetId: parsed.targetId ?? null,
        digest: parsed.digest ?? null,
      },
      items: parsed.signatures.map((s) => ({
        param: s.param ?? parsed.param ?? null,
        publicKey: s.public_key || s.publicKey,
        pkHash: s.pk_hash || s.pkHash || null,
        signature: s.signature,
        label: s.label || '',
      })),
    };
  }
  if ((parsed.public_key || parsed.publicKey) && parsed.signature) {
    return {
      meta: { digest: parsed.digest ?? null },
      items: [{
        param: parsed.param ?? null,
        publicKey: parsed.public_key || parsed.publicKey,
        pkHash: parsed.pk_hash || parsed.pkHash || null,
        signature: parsed.signature,
        label: parsed.label || 'Imported signature',
      }],
    };
  }
  throw new Error('Unrecognized JSON format. Expecting wallet/sign.mjs output or pqcc/quorum-bundle/v1');
}
