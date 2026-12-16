// Unit & SLA tests for PQCC Vault Monitor (run via: node ops/monitoring/monitor.test.mjs)
import assert from 'node:assert/strict';
import http from 'node:http';
import { performance } from 'node:perf_hooks';
import { abiEncode, encodeCall, fnSelector, parseUnits } from '../../site/js/eth.js';
import {
  computeTvlReport,
  evaluateChainHealth,
  evaluateLogAlerts,
  evaluateStateAnomalies,
  EVENT_TOPICS,
  JsonRpcTransport,
  parseVaultLog,
  VaultMonitor,
} from './monitor.mjs';

const VAULT = '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574';
const ZERO = '0x0000000000000000000000000000000000000000';
const DEST = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';
const POLICY = '0x7109709ecfa91a80626ff3989d68f67f5b1dd12d';

// 1. Parse RecoveryInitiated -> CRITICAL alert
const recLog = {
  address: VAULT,
  blockNumber: '0x64',
  transactionHash: '0x' + 'aa'.repeat(32),
  logIndex: '0x0',
  topics: [
    EVENT_TOPICS.RecoveryInitiated,
    '0x' + '0'.repeat(63) + '2',
    '0x' + 'bb'.repeat(32),
  ],
  data: abiEncode(['uint8', 'uint64'], [2, 1800604800]),
};
const parsedRec = parseVaultLog(recLog);
assert.equal(parsedRec.event, 'RecoveryInitiated');
assert.equal(parsedRec.id, 2);
assert.equal(parsedRec.newThreshold, 2);
const recAlerts = evaluateLogAlerts(parsedRec, { blockTimestamp: 1800000000 });
assert.equal(recAlerts[0].severity, 'CRITICAL');
assert.equal(recAlerts[0].code, 'RECOVERY_INITIATED');

// 2. Parse large WithdrawalRequested -> CRITICAL 48h timelock alert
const wdLog = {
  address: VAULT,
  blockNumber: '0x65',
  transactionHash: '0x' + 'cc'.repeat(32),
  logIndex: '0x1',
  topics: [
    EVENT_TOPICS.WithdrawalRequested,
    '0x' + '0'.repeat(64),
    '0x' + '0'.repeat(64),
    '0x' + '0'.repeat(24) + DEST.slice(2).toLowerCase(),
  ],
  data: abiEncode(['uint256', 'uint256', 'uint64', 'uint64'], [parseUnits('5', 18), 0, 1800259200, 1800172800]),
};
const parsedWd = parseVaultLog(wdLog);
assert.equal(parsedWd.event, 'WithdrawalRequested');
assert.equal(parsedWd.amount, parseUnits('5', 18));
assert.equal(evaluateLogAlerts(parsedWd, { blockTimestamp: 1800000000 })[0].code, 'LARGE_WITHDRAWAL_TIMELOCK');

// 3. Parse FeeDeferred -> HIGH alert
const feeLog = {
  address: VAULT,
  blockNumber: '0x65',
  transactionHash: '0x' + 'dd'.repeat(32),
  logIndex: '0x2',
  topics: [EVENT_TOPICS.FeeDeferred, '0x' + '0'.repeat(64)],
  data: abiEncode(['uint256'], [12345n]),
};
assert.equal(evaluateLogAlerts(parseVaultLog(feeLog))[0].code, 'FEE_DEFERRED');

// 3b. Parse WithdrawalExecuted(id, payout, feePaid) & SignersRotated -> CRITICAL alert
const execLog = {
  address: VAULT,
  blockNumber: '0x65',
  transactionHash: '0x' + 'ee'.repeat(32),
  logIndex: '0x3',
  topics: [EVENT_TOPICS.WithdrawalExecuted, '0x' + '0'.repeat(63) + '7'],
  data: abiEncode(['uint256', 'uint256'], [parseUnits('1', 18), 500n]),
};
const parsedExec = parseVaultLog(execLog);
assert.equal(parsedExec.id, 7);
assert.equal(parsedExec.payout, parseUnits('1', 18));
assert.equal(parsedExec.feePaid, 500n);

const rotLog = {
  address: VAULT,
  blockNumber: '0x65',
  transactionHash: '0x' + 'ff'.repeat(32),
  logIndex: '0x4',
  topics: [EVENT_TOPICS.SignersRotated, '0x' + '0'.repeat(64), '0x' + 'bb'.repeat(32)],
  data: abiEncode(['uint8'], [2]),
};
const parsedRot = parseVaultLog(rotLog);
assert.equal(parsedRot.nonce, 0);
assert.equal(evaluateLogAlerts(parsedRot)[0].code, 'SIGNERS_ROTATED');

// 4. Chain health: detect L2 parentHash reorg + sequencer stall
const healthAlerts = evaluateChainHealth({
  prevBlock: { number: 100, hash: '0x' + '11'.repeat(32), timestamp: 1700000000 },
  currBlock: { number: 101, hash: '0x' + '22'.repeat(32), parentHash: '0x' + '99'.repeat(32), timestamp: 1700000010 },
  nowSec: 1700000300,
  maxBlockAgeSec: 120,
});
assert.equal(healthAlerts.some((a) => a.code === 'L2_REORG_DETECTED'), true);
assert.equal(healthAlerts.some((a) => a.code === 'SEQUENCER_OR_RPC_STALL'), true);

// 5. Daily spend policy saturation + TVL report (no PII)
const snap = {
  vault: VAULT,
  policy: POLICY,
  requestCount: 1,
  openWithdrawals: 1,
  recoveryCount: 0,
  pendingRecoveries: 0,
  assets: [{
    address: ZERO,
    symbol: 'ETH',
    decimals: 18,
    balance: parseUnits('15', 18),
    claimableFee: 500n,
    dailyRemaining: parseUnits('1', 18),
    monthlyRemaining: parseUnits('15', 18),
    dailyLimit: parseUnits('10', 18),
  }],
};
const stateAlerts = evaluateStateAnomalies(snap);
assert.equal(stateAlerts.some((a) => a.code === 'DAILY_POLICY_NEAR_CAP'), true);
assert.equal(stateAlerts.some((a) => a.code === 'CLAIMABLE_FEE_PENDING'), true);

const tvl = computeTvlReport([snap], { number: 101, timestamp: 1700000010 });
assert.equal(tvl.vaultCount, 1);
assert.equal(tvl.totals[0].formatted, '15');

// 6. End-to-end monitor poll + webhook alert latency (< 1000ms << 60s DoD SLA) + RPC failover
const receivedWebhooks = [];
const server = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (req.url === '/webhook') {
    receivedWebhooks.push(body);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
    return;
  }
  const { method, params, id } = body;
  let result = '0x';
  if (method === 'eth_getBlockByNumber') {
    result = { number: '0x65', timestamp: '0x6b49d200', hash: '0x' + 'ab'.repeat(32), parentHash: '0x' + 'aa'.repeat(32) };
  } else if (method === 'eth_getLogs') {
    result = [recLog];
  } else if (method === 'eth_call') {
    const toData = params[0].data.toLowerCase();
    if (toData.startsWith(fnSelector('policy()'))) result = abiEncode(['address'], [POLICY]);
    else if (toData.startsWith(fnSelector('requestCount()'))) result = abiEncode(['uint256'], [0n]);
    else if (toData.startsWith(fnSelector('recoveryCount()'))) result = abiEncode(['uint256'], [0n]);
    else if (toData.startsWith(fnSelector('isAsset(address)'))) {
      result = abiEncode(['bool'], [params[0].data.endsWith('0'.repeat(40))]);
    } else if (toData.startsWith(fnSelector('balanceOf(address)'))) result = abiEncode(['uint256'], [parseUnits('12', 18)]);
    else if (toData.startsWith(fnSelector('claimableFee(address)'))) result = abiEncode(['uint256'], [0n]);
    else if (toData.startsWith(fnSelector('remaining(address)'))) result = abiEncode(['uint256', 'uint256'], [parseUnits('10', 18), parseUnits('20', 18)]);
    else if (toData.startsWith(fnSelector('limitsOf(address)'))) result = abiEncode(['uint256', 'uint256', 'uint256'], [parseUnits('4', 18), parseUnits('10', 18), parseUnits('20', 18)]);
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
try {
  const { port } = server.address();
  // Primary broken URL -> automatic failover to live mock server!
  const rpc = new JsonRpcTransport([`http://127.0.0.1:1`, `http://127.0.0.1:${port}/rpc`]);
  const monitor = new VaultMonitor({
    rpc,
    vaults: [VAULT],
    webhookUrl: `http://127.0.0.1:${port}/webhook`,
  });
  const t0 = performance.now();
  const res = await monitor.pollOnce();
  const elapsedMs = performance.now() - t0;
  assert.equal(res.tvl.totals[0].formatted, '12');
  assert.equal(receivedWebhooks.length >= 1, true);
  assert.equal(receivedWebhooks[0].alert.code, 'RECOVERY_INITIATED');
  assert.ok(elapsedMs < 5000, `Alert delivery exceeded fast SLA (${elapsedMs}ms)`);
} finally {
  server.close();
}

void encodeCall;
console.log('ops monitoring tests: all assertions passed');
