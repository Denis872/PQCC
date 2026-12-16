// Tests for PQCC Post-Deployment & Launch-Limit Verifier (run via: node ops/deploy/verify_deployment.test.mjs)
import assert from 'node:assert/strict';
import http from 'node:http';
import { abiEncode, fnSelector } from '../../site/js/eth.js';
import { JsonRpcTransport } from '../monitoring/monitor.mjs';
import { parseAssetCapSpec, verifyProtocolDeployment } from './verify_deployment.mjs';

const FACTORY = '0x1111111111111111111111111111111111111111';
const V44 = '0x4444444444444444444444444444444444444444';
const V65 = '0x6565656565656565656565656565656565656565';
const V87 = '0x8787878787878787878787878787878787878787';
const VAULT = '0x2222222222222222222222222222222222222222';
const POLICY = '0x3333333333333333333333333333333333333333';
const FEE = '0x5555555555555555555555555555555555555555';
const RECIPIENT = '0x7777777777777777777777777777777777777777';
const USDC = '0xaf88d065e77c8cC2239327C5EDb3A432268e5831';

let overrideParam65 = 65n;
let overrideDailyLimit = 100_000_000_000n; // $100k USDC (6 decimals)

const server = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const { method, params, id } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  let result = '0x';

  if (method === 'eth_chainId') {
    result = '0xa4b1'; // Arbitrum One (42161)
  } else if (method === 'eth_getCode') {
    result = '0x60806040';
  } else if (method === 'eth_call') {
    const to = params[0].to.toLowerCase();
    const data = params[0].data.toLowerCase();

    if (to === FACTORY) {
      if (data.startsWith(fnSelector('verifierFor(uint8)'))) {
        const p = BigInt('0x' + data.slice(10));
        const target = p === 44n ? V44 : p === 65n ? V65 : V87;
        result = abiEncode(['address'], [target]);
      }
    } else if (to === V44 || to === V65 || to === V87) {
      if (data.startsWith(fnSelector('parameter_set()'))) {
        const p = to === V44 ? 44n : to === V65 ? overrideParam65 : 87n;
        result = abiEncode(['uint256'], [p]);
      }
    } else if (to === VAULT) {
      if (data.startsWith(fnSelector('verifier()'))) result = abiEncode(['address'], [V44]);
      else if (data.startsWith(fnSelector('threshold()'))) result = abiEncode(['uint256'], [2n]);
      else if (data.startsWith(fnSelector('guardianThreshold()'))) result = abiEncode(['uint256'], [2n]);
      else if (data.startsWith(fnSelector('policy()'))) result = abiEncode(['address'], [POLICY]);
      else if (data.startsWith(fnSelector('fee()'))) result = abiEncode(['address'], [FEE]);
      else if (data.startsWith(fnSelector('feeRecipient()'))) result = abiEncode(['address'], [RECIPIENT]);
      else if (data.startsWith(fnSelector('isAsset(address)'))) result = abiEncode(['bool'], [true]);
      else if (data.startsWith(fnSelector('balanceOf(address)'))) result = abiEncode(['uint256'], [250_000_000_000n]);
      else if (data.startsWith(fnSelector('largeThreshold(address)'))) result = abiEncode(['uint256'], [50_000_000_000n]);
    } else if (to === POLICY) {
      if (data.startsWith(fnSelector('vault()'))) result = abiEncode(['address'], [VAULT]);
      else if (data.startsWith(fnSelector('limitsOf(address)'))) {
        result = abiEncode(['uint256', 'uint256', 'uint256'], [50_000_000_000n, overrideDailyLimit, 1_000_000_000_000n]);
      }
    } else if (to === FEE) {
      if (data.startsWith(fnSelector('vault()'))) result = abiEncode(['address'], [VAULT]);
      else if (data.startsWith(fnSelector('feeRateBps()'))) result = abiEncode(['uint256'], [10n]);
    }
  }

  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
try {
  const { port } = server.address();
  const rpc = new JsonRpcTransport([`http://127.0.0.1:${port}/rpc`]);

  // 1. Happy path: Arbitrum One factory + 3 verifiers + $1M cap / $100k daily USDC launch policy (12.3)
  const usdcCap = parseAssetCapSpec(`${USDC}:1000000000000:100000000000:1000000000000`);
  const report = await verifyProtocolDeployment(rpc, {
    factory: FACTORY,
    expectedVerifiers: { 44: V44, 65: V65, 87: V87 },
    vault: VAULT,
    assetCaps: [usdcCap],
  });
  assert.equal(report.chainId, 42161);
  assert.equal(report.verifiers.mldsa44.parameterSet, 44);
  assert.equal(report.verifiers.mldsa65.parameterSet, 65);
  assert.equal(report.verifiers.mldsa87.parameterSet, 87);
  assert.equal(report.vault.feeRateBps, 10);
  assert.equal(report.vault.assets[0].dailyLimit, '100000000000');

  // 2. Reject wrong daily launch limit (above $100k Gate 0 cap)
  overrideDailyLimit = 250_000_000_000n;
  await assert.rejects(
    () => verifyProtocolDeployment(rpc, { factory: FACTORY, vault: VAULT, assetCaps: [usdcCap] }),
    /exceeds launch ceiling/
  );
  overrideDailyLimit = 100_000_000_000n;

  // 3. Reject miswired verifier parameter_set()
  overrideParam65 = 44n;
  await assert.rejects(
    () => verifyProtocolDeployment(rpc, { factory: FACTORY }),
    /returned parameter_set\(\)=44, expected 65/
  );
} finally {
  server.close();
}

console.log('ops deploy verification tests: all assertions passed');
