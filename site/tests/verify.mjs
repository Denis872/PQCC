// Unit & integration test suite for PQCC Vault UI modules (run via: node site/tests/verify.mjs)
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import {
  abiEncode,
  computeRequestDigest,
  computeRotateDigest,
  decodeGetRecovery,
  decodeGetRequest,
  decodeRevertData,
  DOMAIN_CANCEL,
  DOMAIN_ERC1271,
  DOMAIN_RECOVERY,
  DOMAIN_RECOVERY_VETO,
  DOMAIN_REQUEST,
  DOMAIN_ROTATE,
  DOMAIN_WITHDRAW,
  encodeCall,
  encodeErc1271Quorum,
  fnSelector,
  formatUnits,
  keccak256Hex,
  parseUnits,
  toChecksumAddress,
} from '../js/eth.js';
import { extractSignaturesFromJson, WasmSigner } from '../js/wasm-signer.js';
import {
  DEMO_SANDBOX_IDENTITIES,
  ERC1271_INVALID,
  ERC1271_MAGIC,
  LiveRpcClient,
  SAFE_1271_MAGIC,
  SandboxVaultEngine,
  ZERO_ADDRESS,
} from '../js/rpc.js';

// 1. Keccak-256 & ERC/Contract Selector Vectors
assert.equal(
  keccak256Hex(''),
  '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  'empty string keccak256 mismatch'
);
assert.equal(fnSelector('isValidSignature(bytes32,bytes)'), ERC1271_MAGIC, 'EIP-1271 magic mismatch');
assert.equal(fnSelector('isValidSignature(bytes,bytes)'), SAFE_1271_MAGIC, 'Safe 1271 magic mismatch');
assert.equal(fnSelector('balanceOf(address)'), '0x70a08231', 'ERC-20 balanceOf selector mismatch');
assert.equal(fnSelector('transfer(address,uint256)'), '0xa9059cbb', 'ERC-20 transfer selector mismatch');
assert.equal(fnSelector('transferFrom(address,address,uint256)'), '0x23b872dd', 'ERC-20 transferFrom selector mismatch');
assert.equal(DOMAIN_REQUEST, keccak256Hex('PQCC/v1/request'));
assert.equal(DOMAIN_WITHDRAW, keccak256Hex('PQCC/v1/vault'));
assert.equal(DOMAIN_CANCEL, keccak256Hex('PQCC/v1/cancel'));
assert.equal(DOMAIN_RECOVERY, keccak256Hex('PQCC/v1/recovery'));
assert.equal(DOMAIN_RECOVERY_VETO, keccak256Hex('PQCC/v1/recovery-veto'));
assert.equal(DOMAIN_ROTATE, keccak256Hex('PQCC/v1/rotate'));
assert.equal(DOMAIN_ERC1271, keccak256Hex('PQCC/v1/erc1271'));

// 2. EIP-55 & Units Math
assert.equal(
  toChecksumAddress('0xaf88d065e77c8cc2239327c5edb3a432268e5831'),
  '0xaf88d065e77c8cC2239327C5EDb3A432268e5831'
);
assert.equal(parseUnits('1.5', 18), 1_500_000_000_000_000_000n);
assert.equal(parseUnits('25000.123456', 6), 25_000_123_456n);
assert.equal(formatUnits(1_500_000_000_000_000_000n, 18), '1.5');
assert.equal(formatUnits(25_000_100_000n, 6), '25000.1');

// 3. ABI Round-Trip & Error Decoding
const reqEncoded = abiEncode(
  ['address', 'uint64', 'address', 'uint256', 'uint256', 'uint64', 'uint64', 'uint64', 'bool', 'bool'],
  [
    ZERO_ADDRESS,
    1700000000,
    '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
    500000000000000000n,
    7,
    1700500000,
    1700100000,
    1700000100,
    false,
    false,
  ]
);
const reqDecoded = decodeGetRequest(reqEncoded);
assert.equal(reqDecoded.asset, ZERO_ADDRESS);
assert.equal(reqDecoded.amount, 500000000000000000n);
assert.equal(reqDecoded.nonce, 7n);
assert.equal(reqDecoded.executed, false);

const recEncoded = abiEncode(
  ['bytes32', 'uint8', 'uint64', 'bool', 'bool'],
  [DOMAIN_RECOVERY, 2, 1700604800, false, true]
);
const recDecoded = decodeGetRecovery(recEncoded);
assert.equal(recDecoded.newSignersHash, DOMAIN_RECOVERY);
assert.equal(recDecoded.newThreshold, 2);
assert.equal(recDecoded.cancelled, true);

assert.match(decodeRevertData(fnSelector('NotSigner()')), /NotSigner/);
assert.match(decodeRevertData(encodeCall('LimitExceeded(uint8)', ['uint8'], [1])), /LimitExceeded\(Daily\)/);
assert.throws(() => abiEncode(['uint8'], [256]), /uint8 out of range/);

// Encode PqVaultFactory.createVault dynamic struct tuple without throwing
const factoryCalldata = encodeCall(
  'createVault(uint8,bytes32,(bytes32[],uint8,bytes32[],uint8,address[],uint256[],uint256[],uint256[],uint256[],uint16,address))',
  ['uint8', 'bytes32', '(bytes32[],uint8,bytes32[],uint8,address[],uint256[],uint256[],uint256[],uint256[],uint16,address)'],
  [
    44,
    DOMAIN_REQUEST,
    [
      [DOMAIN_REQUEST, DOMAIN_WITHDRAW],
      2,
      [DOMAIN_CANCEL, DOMAIN_RECOVERY],
      2,
      [ZERO_ADDRESS],
      [100n],
      [200n],
      [500n],
      [1000n],
      10,
      '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
    ],
  ]
);
assert.ok(factoryCalldata.startsWith('0x') && factoryCalldata.length > 200);

// 4. Shipped site/wasm/pqcc_wallet.wasm Integrity + Signing + Zeroization
const wasmBytes = await readFile(new URL('../wasm/pqcc_wallet.wasm', import.meta.url));
const signer = await WasmSigner.fromBytes(wasmBytes, 'site/wasm/pqcc_wallet.wasm');
assert.ok(signer.sha256?.startsWith('0x'));

const testSeed = '0x' + '42'.repeat(32);
const testDigest = keccak256Hex('test-pqcc-digest');
for (const param of [44, 65, 87]) {
  const derived = signer.derivePublicKey(testSeed, param);
  assert.ok(signer.isZeroized(), `WASM buffer not zeroized after derivePublicKey(${param})`);
  const signed = signer.signDigest(testSeed, testDigest, param);
  assert.ok(signer.isZeroized(), `WASM buffer not zeroized after signDigest(${param})`);
  assert.equal(signed.pkHash, derived.pkHash);

  const checkOk = signer.verifySignature({
    param,
    publicKeyHex: signed.publicKey,
    signatureHex: signed.signature,
    digestHex: testDigest,
  });
  assert.equal(checkOk.valid, true, `ML-DSA-${param} verification failed`);
  assert.ok(signer.isZeroized(), 'WASM buffer not zeroized after verifySignature');

  const checkBad = signer.verifySignature({
    param,
    publicKeyHex: signed.publicKey,
    signatureHex: signed.signature,
    digestHex: DOMAIN_REQUEST,
  });
  assert.equal(checkBad.valid, false, `ML-DSA-${param} must reject wrong digest`);
}

// 5. End-to-End SandboxVaultEngine Flow (Deposit, Quorum Execute, Timelock, Guardian Cancel, Recovery, ERC-1271)
const sim = new SandboxVaultEngine(signer);
const snap0 = sim.snapshot();
assert.equal(snap0.requestCount, 1, 'Expected initial seeded request #0');
assert.equal(snap0.signers.length, 3);
assert.equal(snap0.guardians.length, 3);

// Deposit 2 ETH
sim.depositEth(parseUnits('2', 18));
assert.equal(sim.snapshot().assets[0].balance, parseUnits('20.5', 18));

// Complete Signer 2 signature on Request #0 and execute
const seededSigs = sim.preSeededSignatures.get(0);
const req0 = sim.requests[0];
const s2 = DEMO_SANDBOX_IDENTITIES[1];
const s3 = DEMO_SANDBOX_IDENTITIES[2];
const g1 = DEMO_SANDBOX_IDENTITIES[3];
const g2 = DEMO_SANDBOX_IDENTITIES[4];

const sig2 = signer.signDigest(s2.seed, req0.digest, 44);
assert.throws(
  () =>
    sim.executeWithdrawal({
      id: 0,
      publicKeys: [seededSigs[0].publicKey, seededSigs[0].publicKey],
      signatures: [seededSigs[0].signature, seededSigs[0].signature],
    }),
  /DuplicateKey/
);

// Trailing bad signature beyond required threshold must be rejected (matches PqVault._checkQuorum)
assert.throws(
  () =>
    sim.executeWithdrawal({
      id: 0,
      publicKeys: [seededSigs[0].publicKey, sig2.publicKey, s3.seed],
      signatures: [seededSigs[0].signature, sig2.signature, sig2.signature],
    }),
  /NotSigner/
);

sim.executeWithdrawal({
  id: 0,
  publicKeys: [seededSigs[0].publicKey, sig2.publicKey],
  signatures: [seededSigs[0].signature, sig2.signature],
});
assert.equal(sim.requests[0].executed, true);

// Deadline above MAX_REQUEST_TTL (30 days) must reject
assert.throws(
  () =>
    sim.requestWithdrawal({
      asset: ZERO_ADDRESS,
      to: '0x90F79bf6EB2c4f870365E785982E1f101E93b906',
      amount: parseUnits('0.1', 18),
      deadline: sim.blockTimestamp + 31 * 86400,
      publicKeyHex: seededSigs[0].publicKey,
      signatureHex: seededSigs[0].signature,
    }),
  /DeadlinePassed/
);

// Create large withdrawal (> 2 ETH -> 48h timelock)
const largeAmt = parseUnits('3', 18);
const deadline1 = sim.blockTimestamp + 72 * 3600;
const reqDigest1 = computeRequestDigest({
  chainId: sim.chainId,
  vault: sim.vault,
  id: 1,
  asset: ZERO_ADDRESS,
  to: '0x90F79bf6EB2c4f870365E785982E1f101E93b906',
  amount: largeAmt,
  deadline: deadline1,
});
const reqSig1 = signer.signDigest(s3.seed, reqDigest1, 44);
const created1 = sim.requestWithdrawal({
  asset: ZERO_ADDRESS,
  to: '0x90F79bf6EB2c4f870365E785982E1f101E93b906',
  amount: largeAmt,
  deadline: deadline1,
  publicKeyHex: reqSig1.publicKey,
  signatureHex: reqSig1.signature,
});
assert.equal(created1.id, 1);

const wSig1a = signer.signDigest(s2.seed, sim.requests[1].digest, 44);
const wSig1b = signer.signDigest(s3.seed, sim.requests[1].digest, 44);
assert.throws(
  () => sim.executeWithdrawal({ id: 1, publicKeys: [wSig1a.publicKey, wSig1b.publicKey], signatures: [wSig1a.signature, wSig1b.signature] }),
  /NotYetExecutable/
);

// Guardians cancel request #1 -> budget restored!
const cSig1 = signer.signDigest(g1.seed, sim.requests[1].cancelDigest, 44);
const cSig2 = signer.signDigest(g2.seed, sim.requests[1].cancelDigest, 44);
sim.cancelWithdrawal({ id: 1, publicKeys: [cSig1.publicKey, cSig2.publicKey], signatures: [cSig1.signature, cSig2.signature] });
assert.equal(sim.requests[1].cancelled, true);
assert.equal(sim.snapshot().assets[0].spent.daily.spent, parseUnits('1.25', 18));

// JSON import helper handles both bundle & wallet/sign.mjs schemas
const extracted = extractSignaturesFromJson({
  param: 44,
  public_key: sig2.publicKey,
  pk_hash: sig2.pkHash,
  signature: sig2.signature,
});
assert.equal(extracted.items.length, 1);
assert.equal(extracted.items[0].pkHash, sig2.pkHash);

// Safe ERC-1271 check (0x1626ba7e & 0x20c13b0b)
const safeHash = keccak256Hex('safe-tx-test');
const ercResult0 = sim.verifyErc1271({
  hashOrMessage: safeHash,
  isRawMessage: false,
  publicKeys: [sig2.publicKey],
  signatures: [sig2.signature],
});
assert.equal(ercResult0.valid, false);
assert.equal(ercResult0.magic, ERC1271_INVALID);

const rawMsg = 'Authorize Safe settlement #42';
const rawBaseHash = keccak256Hex(rawMsg);
const safeMsgDigest = sim.verifyErc1271({
  hashOrMessage: rawMsg,
  isRawMessage: true,
  publicKeys: [],
  signatures: [],
}).digest;
const eSig1 = signer.signDigest(DEMO_SANDBOX_IDENTITIES[0].seed, safeMsgDigest, 44);
const eSig2 = signer.signDigest(s2.seed, safeMsgDigest, 44);
const safeResult = sim.verifyErc1271({
  hashOrMessage: rawMsg,
  isRawMessage: true,
  publicKeys: [eSig1.publicKey, eSig2.publicKey],
  signatures: [eSig1.signature, eSig2.signature],
});
assert.equal(safeResult.valid, true);
assert.equal(safeResult.magic, SAFE_1271_MAGIC);
assert.ok(encodeErc1271Quorum([eSig1.publicKey, eSig2.publicKey], [eSig1.signature, eSig2.signature]).startsWith('0x'));

// Recovery: initiate, 7d lock, veto, initiate again, advance +7d, execute rotation
const newSeedA = '0x' + '55'.repeat(32);
const newSeedB = '0x' + '66'.repeat(32);
const pkHashA = signer.derivePublicKey(newSeedA, 44).pkHash;
const pkHashB = signer.derivePublicKey(newSeedB, 44).pkHash;
const recDigest0 = sim.recoveries.length;
assert.equal(recDigest0, 0);

// Guardian 1 & 2 sign recovery #0
const { computeRecoveryDigest } = await import('../js/eth.js');
const rd0 = computeRecoveryDigest({
  chainId: sim.chainId,
  vault: sim.vault,
  id: 0,
  newSigners: [pkHashA, pkHashB],
  newThreshold: 2,
});
const rg1 = signer.signDigest(g1.seed, rd0, 44);
const rg2 = signer.signDigest(g2.seed, rd0, 44);
sim.initiateRecovery({
  newSigners: [pkHashA, pkHashB],
  newThreshold: 2,
  publicKeys: [rg1.publicKey, rg2.publicKey],
  signatures: [rg1.signature, rg2.signature],
});
assert.throws(() => sim.executeRecovery({ id: 0, newSigners: [pkHashA, pkHashB] }), /RecoveryNotYetExecutable/);

// Signer 2 vetoes recovery #0
const vetoSig = signer.signDigest(s2.seed, sim.recoveries[0].vetoDigest, 44);
sim.vetoRecovery({ id: 0, publicKeyHex: vetoSig.publicKey, signatureHex: vetoSig.signature });
assert.equal(sim.recoveries[0].cancelled, true);

// Recovery #1 succeeds after 7 days
const rd1 = computeRecoveryDigest({
  chainId: sim.chainId,
  vault: sim.vault,
  id: 1,
  newSigners: [pkHashA, pkHashB],
  newThreshold: 2,
});
const rg1b = signer.signDigest(g1.seed, rd1, 44);
const rg2b = signer.signDigest(g2.seed, rd1, 44);
sim.initiateRecovery({
  newSigners: [pkHashA, pkHashB],
  newThreshold: 2,
  publicKeys: [rg1b.publicKey, rg2b.publicKey],
  signatures: [rg1b.signature, rg2b.signature],
});
sim.advanceTime(7 * 86400 + 1);
sim.executeRecovery({ id: 1, newSigners: [pkHashA, pkHashB] });
assert.deepEqual(sim.signers, [pkHashA, pkHashB]);

// Direct quorum rotateSigners works and prevents nonce replay
const rotDigest = computeRotateDigest({
  chainId: sim.chainId,
  vault: sim.vault,
  nonce: sim.rotationNonce,
  newSigners: [pkHashB, pkHashA],
  newThreshold: 2,
});
const rotA = signer.signDigest(newSeedA, rotDigest, 44);
const rotB = signer.signDigest(newSeedB, rotDigest, 44);
sim.rotateSigners({
  newSigners: [pkHashB, pkHashA],
  newThreshold: 2,
  publicKeys: [rotA.publicKey, rotB.publicKey],
  signatures: [rotA.signature, rotB.signature],
});
assert.deepEqual(sim.signers, [pkHashB, pkHashA]);
assert.equal(sim.rotationNonce, 1);

// Recovery rejects zero or duplicate hashes
assert.throws(
  () => sim.initiateRecovery({ newSigners: ['0x' + '00'.repeat(32)], newThreshold: 1, publicKeys: [], signatures: [] }),
  /InvalidSignerSet/
);
assert.throws(
  () => sim.initiateRecovery({ newSigners: [pkHashA, pkHashA], newThreshold: 1, publicKeys: [], signatures: [] }),
  /InvalidSignerSet/
);

// LiveRpcClient must fail closed when verifier parameter set cannot be probed (never fall back to 44)
{
  const dummyVault = '0x2222222222222222222222222222222222222222';
  const dummyVerifier = '0x3333333333333333333333333333333333333333';
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const { method, params, id } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    let result = '0x';
    if (method === 'eth_chainId') result = '0xa4b1';
    else if (method === 'eth_getBlockByNumber') result = { number: '0x1', timestamp: '0x65' };
    else if (method === 'eth_call') {
      const sel = params[0].data.slice(0, 10).toLowerCase();
      if (sel === fnSelector('verifier()')) result = abiEncode(['address'], [dummyVerifier]);
      else if (sel === fnSelector('policy()') || sel === fnSelector('fee()') || sel === fnSelector('feeRecipient()')) {
        result = abiEncode(['address'], [ZERO_ADDRESS]);
      } else if (sel === fnSelector('signers()') || sel === fnSelector('guardians()')) {
        result = abiEncode(['bytes32[]'], [[DOMAIN_REQUEST]]);
      } else if (
        sel === fnSelector('threshold()') || sel === fnSelector('guardianThreshold()')
        || sel === fnSelector('TIMELOCK()') || sel === fnSelector('RECOVERY_TIMELOCK()')
        || sel === fnSelector('requestCount()') || sel === fnSelector('recoveryCount()')
      ) {
        result = abiEncode(['uint256'], [1n]);
      } else if (sel === fnSelector('parameter_set()') || sel === fnSelector('parameterSet()')) {
        result = '0x';
      }
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const { port } = server.address();
    const client = new LiveRpcClient({ rpcUrl: `http://127.0.0.1:${port}/`, chainId: 42161 });
    await assert.rejects(() => client.loadVaultState(dummyVault), /Cannot determine ML-DSA parameter set/);
  } finally {
    server.close();
  }
}

// Expire withdrawal refunds spent policy budget
const expDeadline = sim.blockTimestamp + 100;
const expAmt = parseUnits('1', 18);
const expReqDigest = computeRequestDigest({
  chainId: sim.chainId,
  vault: sim.vault,
  id: sim.requests.length,
  asset: ZERO_ADDRESS,
  to: '0x90F79bf6EB2c4f870365E785982E1f101E93b906',
  amount: expAmt,
  deadline: expDeadline,
});
const expSig = signer.signDigest(newSeedA, expReqDigest, 44);
const expId = sim.requestWithdrawal({
  asset: ZERO_ADDRESS,
  to: '0x90F79bf6EB2c4f870365E785982E1f101E93b906',
  amount: expAmt,
  deadline: expDeadline,
  publicKeyHex: expSig.publicKey,
  signatureHex: expSig.signature,
}).id;
const spentDuring = sim.snapshot().assets[0].spent.daily.spent;
assert.equal(spentDuring, expAmt);
sim.advanceTime(200);
sim.expireWithdrawal(expId);
assert.equal(sim.snapshot().assets[0].spent.daily.spent, 0n);

// Static §8 #14 check: no console.log in site/js/
for (const file of ['eth.js', 'wasm-signer.js', 'rpc.js', 'vault-app.js']) {
  const src = await readFile(new URL(`../js/${file}`, import.meta.url), 'utf8');
  assert.ok(!src.includes('console.log('), `${file} must not call console.log`);
}

console.log('site vault modules: all assertions passed');
