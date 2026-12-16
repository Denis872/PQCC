// Node test + QR benchmark emitter for site/js/qr.js (run via: node site/tests/verify-qr.mjs)
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { computeErc1271Digest, computeRequestDigest, keccak256Hex } from '../js/eth.js';
import { recomputeAndAuditIntent } from '../js/airgap-app.js';
import {
  base45Decode,
  base45Encode,
  capacityForVersion,
  decodeIntentQr,
  encodeCompactIntentQr,
  encodeIntentQrPayload,
  encodeQr,
  encodeSignaturePacket,
  PqQrAssembler,
  renderQrSvg,
  splitSignatureIntoQrFrames,
} from '../js/qr.js';
import { WasmSigner } from '../js/wasm-signer.js';

const dumpBench = process.argv.includes('--dump-bench');
const dumpAll = process.argv.includes('--dump-all');

// 1. Base45 RFC 9285 round-trip vectors
assert.equal(base45Encode(new Uint8Array([0x41, 0x42])), 'BB8');
assert.deepEqual(base45Decode('BB8'), new Uint8Array([0x41, 0x42]));
assert.equal(base45Encode(new TextEncoder().encode('Hello!!')), '%69 VD92EX0');
assert.deepEqual(new TextDecoder().decode(base45Decode('%69 VD92EX0')), 'Hello!!');

// 2. Intent QR generation (single frame)
const digest = computeRequestDigest({
  chainId: 42161,
  vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
  id: 0,
  asset: '0x0000000000000000000000000000000000000000',
  to: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
  amount: 1250000000000000000n,
  deadline: 1800000000,
});
const intentJson = encodeIntentQrPayload({
  chainId: 42161,
  vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
  action: 'request',
  targetId: 0,
  symbol: 'ETH',
  to: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
  amountDisplay: '1.25 ETH',
  amountRaw: '1250000000000000000',
  deadline: 1800000000,
  param: 44,
  digest,
});
const compactIntent = encodeCompactIntentQr({
  chainId: 42161,
  vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
  action: 'request',
  targetId: 0,
  symbol: 'ETH',
  to: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
  amountRaw: 1250000000000000000n,
  deadline: 1800000000,
  param: 44,
  digest,
});
const decodedCompact = decodeIntentQr(compactIntent);
assert.equal(decodedCompact.digest, digest);
assert.equal(decodedCompact.amountRaw, '1250000000000000000');

const intentQr = encodeQr(compactIntent, { ecLevel: 'M' });
assert.equal(intentQr.mode, 'alphanumeric');
assert.ok(renderQrSvg(intentQr).startsWith('<svg '));

// 3. Load real WASM signer & verify all 3 ML-DSA sets over animated QR packet framing
const wasmBytes = await readFile(new URL('../wasm/pqcc_wallet.wasm', import.meta.url));
const signer = await WasmSigner.fromBytes(wasmBytes, 'site/wasm/pqcc_wallet.wasm');
const seed = '0x' + '22'.repeat(32);

const benchResults = {
  intentBytes: compactIntent.length,
  intentQrVersion: intentQr.version,
  intentQrSize: intentQr.size,
  intentJsonBytes: intentJson.length,
  profiles: [],
  sampleMatrices: [],
};

const profiles = [
  { version: 8, ecLevel: 'M' },
  { version: 10, ecLevel: 'M' },
  { version: 12, ecLevel: 'M' },
  { version: 12, ecLevel: 'L' },
  { version: 14, ecLevel: 'L' },
];

for (const param of [44, 65, 87]) {
  const tSign0 = performance.now();
  const signed = signer.signDigest(seed, digest, param);
  const signMs = performance.now() - tSign0;

  const packet = encodeSignaturePacket({
    param,
    digestHex: digest,
    publicKeyHex: signed.publicKey,
    signatureHex: signed.signature,
  });

  // Base64 byte-mode comparison (as referenced in wallet/README.md)
  const rawCombinedBytes = (signed.publicKey.length - 2) / 2 + (signed.signature.length - 2) / 2;
  const base64Bytes = Math.ceil(rawCombinedBytes / 3) * 4;
  const hexJsonBytes = JSON.stringify({
    param,
    public_key: signed.publicKey,
    pk_hash: signed.pkHash,
    signature: signed.signature,
  }).length;

  for (const prof of profiles) {
    const tEnc0 = performance.now();
    const framed = splitSignatureIntoQrFrames(packet, prof);
    const matrices = framed.frames.map((frameText) => encodeQr(frameText, { ecLevel: prof.ecLevel }));
    const encodeMs = performance.now() - tEnc0;

    // Out-of-order reassembly + WASM verification round trip
    const shuffled = [...framed.frames].reverse();
    const assembler = new PqQrAssembler();
    let res = null;
    for (const f of shuffled) res = assembler.feed(f);
    assert.equal(res.complete, true);
    assert.equal(res.packet.param, param);
    assert.equal(res.packet.digest, digest);
    assert.equal(res.packet.publicKey, signed.publicKey);
    assert.equal(res.packet.signature, signed.signature);

    const check = signer.verifySignature({
      param: res.packet.param,
      publicKeyHex: res.packet.publicKey,
      signatureHex: res.packet.signature,
      digestHex: res.packet.digest,
    });
    assert.equal(check.valid, true, `WASM verify failed after QR round-trip for ML-DSA-${param}`);
    assert.ok(signer.isZeroized());

    // Tampered frame checksum must reject
    const badFrame = framed.frames[0].slice(0, -1) + (framed.frames[0].endsWith('A') ? 'B' : 'A');
    const badAsm = new PqQrAssembler();
    let failed = false;
    try {
      for (const f of [badFrame, ...framed.frames.slice(1)]) badAsm.feed(f);
    } catch {
      failed = true;
    }
    assert.equal(failed, true, 'Tampered QR frame must trigger CRC failure');

    // Compute Byte-mode Base64 equivalent frame count for comparison
    const b64Cap = capacityForVersion(prof.version, prof.ecLevel, false);
    const b64Frames = Math.ceil(base64Bytes / Math.max(1, b64Cap - 16));

    benchResults.profiles.push({
      param,
      qrVersion: prof.version,
      qrModules: 17 + 4 * prof.version,
      ecLevel: prof.ecLevel,
      rawPayloadBytes: rawCombinedBytes,
      packetBytes: packet.length,
      base64Chars: base64Bytes,
      hexJsonBytes,
      rawChunkBytes: framed.rawChunkBytes,
      alphaFrames: framed.totalFrames,
      base64Frames: b64Frames,
      signMs: Number(signMs.toFixed(2)),
      encodeAllMs: Number(encodeMs.toFixed(2)),
      encodePerFrameMs: Number((encodeMs / framed.totalFrames).toFixed(2)),
    });

    if (dumpAll || (dumpBench && prof.version === 12 && (param === 44 || param === 87))) {
      matrices.forEach((m, idx) => {
        benchResults.sampleMatrices.push({
          kind: `ML-DSA-${param}-V${prof.version}-${prof.ecLevel}`,
          frameIndex: idx,
          expectedText: framed.frames[idx],
          size: m.size,
          mask: m.mask,
          rows: m.modules.map((r) => Array.from(r)),
        });
      });
    }
  }
}

// 4. §8 #16 Architectural & zero-seed-leakage invariants on offline air-gap code
const airgapSrc = await readFile(new URL('../js/airgap-app.js', import.meta.url), 'utf8');
const qrSrc = await readFile(new URL('../js/qr.js', import.meta.url), 'utf8');
assert.ok(!airgapSrc.includes('./rpc.js'), 'airgap-app.js must not import rpc.js');
assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket/.test(airgapSrc), 'airgap-app.js must perform zero direct network calls');
assert.ok(!qrSrc.includes('fetch') && !qrSrc.includes('console.log'), 'qr.js must be pure offline data logic');
assert.ok(!airgapSrc.includes('console.log('), 'airgap-app.js must never call console.log');

// Ensure seed bytes/hex can never leak inside generated QR packets
const leakCheckPacket = encodeSignaturePacket({
  param: 44,
  digestHex: digest,
  publicKeyHex: signer.derivePublicKey(seed, 44).publicKey,
  signatureHex: signer.signDigest(seed, digest, 44).signature,
});
const seedRaw = Buffer.from(seed.slice(2), 'hex');
assert.equal(Buffer.from(leakCheckPacket).includes(seedRaw), false, 'QR binary packet must not contain seed bytes');
const leakFrames = splitSignatureIntoQrFrames(leakCheckPacket, { version: 12, ecLevel: 'L' }).frames.join('');
assert.equal(leakFrames.includes('22222222'), false, 'QR frames must not expose raw seed hex');

// Regression test: RFC 9285 Base45 includes ASCII space (' '), so newline-only frame splitting must preserve spaces.
const craftedPkt = new Uint8Array([0x51, 44, ...new Uint8Array(32).fill(0x24), 0, 2, 0, 2, 0x0e, 0x3d, 0x00, 0x24]);
const craftedFrames = splitSignatureIntoQrFrames(craftedPkt, { version: 12, ecLevel: 'L' });
assert.ok(craftedFrames.frames[0].includes(' '), 'expected Base45 space inside crafted test frame');
const asmSpace = new PqQrAssembler();
let spaceOut = null;
for (const l of (craftedFrames.frames.join('\n') + '\n').split(/\r?\n+/).filter((x) => x.startsWith('PQCC1'))) {
  spaceOut = asmSpace.feed(l);
}
assert.equal(spaceOut.complete, true);
assert.equal(spaceOut.packet.signature, '0x0024');

// Security regression tests for H-01 & L-04:
// 1. ERC-1271 without rawHash must be rejected both by decodeIntentQr and recomputeAndAuditIntent
const rawHash = keccak256Hex('erc1271-order');
const validErcDigest = computeErc1271Digest({
  chainId: 42161,
  vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
  hash: rawHash,
});
assert.throws(
  () =>
    encodeCompactIntentQr({
      chainId: 42161,
      vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
      action: 'erc1271',
      digest,
    }),
  /rawHash/
);
assert.throws(
  () =>
    decodeIntentQr(
      JSON.stringify({
        schema: 'pqcc/qr-intent/v1',
        chainId: 42161,
        vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
        action: 'erc1271',
        digest,
      })
    ),
  /rawHash/
);
const blindAttempt = recomputeAndAuditIntent({
  chainId: 42161,
  vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
  action: 'erc1271',
  digest,
});
assert.equal(blindAttempt.matches, false);

const validErcPayload = encodeIntentQrPayload({
  chainId: 42161,
  vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
  action: 'erc1271',
  rawHash,
  digest: validErcDigest,
});
const validErcDecoded = decodeIntentQr(validErcPayload);
assert.equal(recomputeAndAuditIntent(validErcDecoded).matches, true);

// 2. Non-20-byte addresses and non-hex PQCC1 headers must reject
assert.throws(
  () =>
    encodeCompactIntentQr({
      chainId: 42161,
      vault: '0x1234',
      action: 'request',
      digest,
    }),
  /20-byte/
);
assert.throws(() => new PqQrAssembler().feed('PQCC10G01000000000000BB8'), /Malformed PQCC1 frame header/);

if (dumpBench || dumpAll) {
  benchResults.sampleMatrices.push({
    kind: 'INTENT-REQUEST',
    frameIndex: 0,
    expectedText: compactIntent,
    size: intentQr.size,
    mask: intentQr.mask,
    rows: intentQr.modules.map((r) => Array.from(r)),
  });
  process.stdout.write(JSON.stringify(benchResults));
} else {
  console.log('site qr modules: all assertions passed');
}
