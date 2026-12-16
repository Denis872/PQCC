#!/usr/bin/env node
// PQCC Vault Event Monitor, Anomaly Detector (<1 min SLA), and TVL Reporter (Task 9.2).
// Reuses zero-dependency Keccak-256 and ABI codecs from site/js/eth.js.

import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  decodeGetRecovery,
  decodeGetRequest,
  decodePolicyRemaining,
  decodeWordAddress,
  decodeWordUint,
  encodeCall,
  fnSelector,
  formatUnits,
  keccak256Hex,
  normalizeHex,
  shortHex,
  toChecksumAddress,
  utf8ToBytes,
} from '../../site/js/eth.js';

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';

export const EVENT_SIGNATURES = {
  Deposited: 'Deposited(address,uint256)',
  WithdrawalRequested: 'WithdrawalRequested(uint256,address,address,uint256,uint256,uint64,uint64)',
  WithdrawalExecuted: 'WithdrawalExecuted(uint256,uint256,uint256)',
  WithdrawalCancelled: 'WithdrawalCancelled(uint256)',
  WithdrawalExpired: 'WithdrawalExpired(uint256)',
  FeeCollected: 'FeeCollected(address,uint256)',
  FeeDeferred: 'FeeDeferred(address,uint256)',
  RecoveryInitiated: 'RecoveryInitiated(uint256,bytes32,uint8,uint64)',
  RecoveryVetoed: 'RecoveryVetoed(uint256,bytes32)',
  RecoveryExecuted: 'RecoveryExecuted(uint256,bytes32,uint8)',
  SignersRotated: 'SignersRotated(uint256,bytes32,uint8)',
  VaultCreated: 'VaultCreated(address,uint8,bytes32)',
};

export const EVENT_TOPICS = Object.fromEntries(
  Object.entries(EVENT_SIGNATURES).map(([name, sig]) => [name, keccak256Hex(utf8ToBytes(sig)).toLowerCase()])
);

const TOPIC_TO_NAME = Object.fromEntries(Object.entries(EVENT_TOPICS).map(([k, v]) => [v, k]));

function readWord(hexNoPrefix, byteOffset) {
  return BigInt(`0x${hexNoPrefix.slice(byteOffset * 2, byteOffset * 2 + 64)}`);
}

function topicAddress(topic) {
  return toChecksumAddress(`0x${topic.slice(-40)}`);
}

export function parseVaultLog(log) {
  const topic0 = String(log.topics?.[0] || '').toLowerCase();
  const eventName = TOPIC_TO_NAME[topic0];
  if (!eventName) return null;

  const data = normalizeHex(log.data || '0x');
  const base = {
    event: eventName,
    address: toChecksumAddress(log.address),
    blockNumber: Number(BigInt(log.blockNumber || '0x0')),
    txHash: log.transactionHash || '',
    logIndex: Number(BigInt(log.logIndex || '0x0')),
  };

  switch (eventName) {
    case 'Deposited':
      return { ...base, asset: topicAddress(log.topics[1]), amount: readWord(data, 0) };
    case 'WithdrawalRequested':
      return {
        ...base,
        id: Number(BigInt(log.topics[1])),
        asset: topicAddress(log.topics[2]),
        to: topicAddress(log.topics[3]),
        amount: readWord(data, 0),
        nonce: readWord(data, 32),
        deadline: Number(readWord(data, 64)),
        executeAfter: Number(readWord(data, 96)),
      };
    case 'WithdrawalExecuted':
      return {
        ...base,
        id: Number(BigInt(log.topics[1])),
        payout: data.length >= 128 ? readWord(data, 0) : 0n,
        feePaid: data.length >= 128 ? readWord(data, 32) : 0n,
      };
    case 'WithdrawalCancelled':
    case 'WithdrawalExpired':
      return { ...base, id: Number(BigInt(log.topics[1])) };
    case 'FeeCollected':
    case 'FeeDeferred':
      return { ...base, asset: topicAddress(log.topics[1]), amount: readWord(data, 0) };
    case 'RecoveryInitiated':
      return {
        ...base,
        id: Number(BigInt(log.topics[1])),
        newSignersHash: log.topics[2],
        newThreshold: Number(readWord(data, 0)),
        executeAfter: Number(readWord(data, 32)),
      };
    case 'RecoveryVetoed':
      return { ...base, id: Number(BigInt(log.topics[1])), pkHash: log.topics[2] };
    case 'RecoveryExecuted':
      return {
        ...base,
        id: Number(BigInt(log.topics[1])),
        newSignersHash: log.topics[2],
        newThreshold: Number(readWord(data, 0)),
      };
    case 'SignersRotated':
      return {
        ...base,
        nonce: Number(BigInt(log.topics[1])),
        newSignersHash: log.topics[2],
        newThreshold: Number(readWord(data, 0)),
      };
    case 'VaultCreated':
      return {
        ...base,
        vault: topicAddress(log.topics[1]),
        parameterSet: Number(BigInt(log.topics[2])),
        salt: `0x${data.slice(0, 64)}`,
      };
    default:
      return base;
  }
}

export function evaluateLogAlerts(parsed, { blockTimestamp = Math.floor(Date.now() / 1000) } = {}) {
  const alerts = [];
  if (!parsed) return alerts;

  if (parsed.event === 'RecoveryInitiated') {
    alerts.push({
      severity: 'CRITICAL',
      code: 'RECOVERY_INITIATED',
      vault: parsed.address,
      summary: `Signer recovery #${parsed.id} initiated (new threshold=${parsed.newThreshold}). Veto window closes ${new Date(parsed.executeAfter * 1000).toISOString()}.`,
      txHash: parsed.txHash,
      blockNumber: parsed.blockNumber,
    });
  } else if (parsed.event === 'WithdrawalRequested') {
    const isTimelocked = parsed.executeAfter > blockTimestamp;
    if (isTimelocked) {
      alerts.push({
        severity: 'CRITICAL',
        code: 'LARGE_WITHDRAWAL_TIMELOCK',
        vault: parsed.address,
        summary: `Large withdrawal #${parsed.id} (${parsed.amount} raw units of ${shortHex(parsed.asset)}) to ${parsed.to}; 48h timelock until ${new Date(parsed.executeAfter * 1000).toISOString()}.`,
        txHash: parsed.txHash,
        blockNumber: parsed.blockNumber,
      });
    } else {
      alerts.push({
        severity: 'INFO',
        code: 'WITHDRAWAL_REQUESTED',
        vault: parsed.address,
        summary: `Withdrawal #${parsed.id} requested to ${parsed.to} (${parsed.amount} raw units).`,
        txHash: parsed.txHash,
        blockNumber: parsed.blockNumber,
      });
    }
  } else if (parsed.event === 'FeeDeferred') {
    alerts.push({
      severity: 'HIGH',
      code: 'FEE_DEFERRED',
      vault: parsed.address,
      summary: `Fee transfer failed cleanly into claimableFee for asset ${shortHex(parsed.asset)} (${parsed.amount} units). Check feeRecipient.`,
      txHash: parsed.txHash,
      blockNumber: parsed.blockNumber,
    });
  } else if (parsed.event === 'WithdrawalCancelled') {
    alerts.push({
      severity: 'HIGH',
      code: 'GUARDIAN_CANCELLED',
      vault: parsed.address,
      summary: `Guardian quorum cancelled withdrawal request #${parsed.id}. Verify whether attack/phishing occurred.`,
      txHash: parsed.txHash,
      blockNumber: parsed.blockNumber,
    });
  } else if (parsed.event === 'RecoveryVetoed' || parsed.event === 'RecoveryExecuted') {
    alerts.push({
      severity: 'HIGH',
      code: parsed.event === 'RecoveryVetoed' ? 'RECOVERY_VETOED' : 'RECOVERY_EXECUTED',
      vault: parsed.address,
      summary: `${parsed.event} for recovery #${parsed.id}.`,
      txHash: parsed.txHash,
      blockNumber: parsed.blockNumber,
    });
  } else if (parsed.event === 'SignersRotated') {
    alerts.push({
      severity: 'CRITICAL',
      code: 'SIGNERS_ROTATED',
      vault: parsed.address,
      summary: `Signer quorum rotated (nonce #${parsed.nonce}, new threshold=${parsed.newThreshold}).`,
      txHash: parsed.txHash,
      blockNumber: parsed.blockNumber,
    });
  }
  return alerts;
}

export function evaluateChainHealth({
  prevBlock = null,
  currBlock,
  nowSec = Math.floor(Date.now() / 1000),
  maxBlockAgeSec = 120,
}) {
  const alerts = [];
  if (prevBlock && currBlock.number > prevBlock.number && currBlock.number === prevBlock.number + 1) {
    if (currBlock.parentHash && prevBlock.hash && currBlock.parentHash.toLowerCase() !== prevBlock.hash.toLowerCase()) {
      alerts.push({
        severity: 'CRITICAL',
        code: 'L2_REORG_DETECTED',
        summary: `Block parentHash mismatch at #${currBlock.number}: expected ${shortHex(prevBlock.hash)}, got ${shortHex(currBlock.parentHash)}. Re-verify pending withdrawals after ~13m48s L1 finality.`,
        blockNumber: currBlock.number,
      });
    }
  } else if (prevBlock && currBlock.number <= prevBlock.number && currBlock.hash?.toLowerCase() !== prevBlock.hash?.toLowerCase()) {
    alerts.push({
      severity: 'CRITICAL',
      code: 'L2_REORG_DETECTED',
      summary: `Chain tip rolled back or forked at block #${currBlock.number} (${shortHex(prevBlock.hash)} -> ${shortHex(currBlock.hash)}).`,
      blockNumber: currBlock.number,
    });
  }

  const ageSec = nowSec - currBlock.timestamp;
  if (ageSec > maxBlockAgeSec) {
    alerts.push({
      severity: 'HIGH',
      code: 'SEQUENCER_OR_RPC_STALL',
      summary: `Latest block #${currBlock.number} is ${ageSec}s old (> ${maxBlockAgeSec}s threshold).`,
      blockNumber: currBlock.number,
    });
  }
  return alerts;
}

export function evaluateStateAnomalies(vaultSnapshot, { dailySatThresholdPct = 80 } = {}) {
  const alerts = [];
  for (const a of vaultSnapshot.assets || []) {
    if (a.dailyLimit > 0n) {
      const used = a.dailyLimit > a.dailyRemaining ? a.dailyLimit - a.dailyRemaining : 0n;
      const pct = Number((used * 100n) / a.dailyLimit);
      if (pct >= dailySatThresholdPct) {
        alerts.push({
          severity: 'HIGH',
          code: 'DAILY_POLICY_NEAR_CAP',
          vault: vaultSnapshot.vault,
          summary: `${a.symbol} 24h spend cap at ${pct}% (${formatUnits(used, a.decimals, 4)} / ${formatUnits(a.dailyLimit, a.decimals, 4)} ${a.symbol}).`,
        });
      }
    }
    if (a.claimableFee > 0n) {
      alerts.push({
        severity: 'WARN',
        code: 'CLAIMABLE_FEE_PENDING',
        vault: vaultSnapshot.vault,
        summary: `${a.symbol} has ${formatUnits(a.claimableFee, a.decimals, 6)} deferred claimableFee waiting.`,
      });
    }
  }
  return alerts;
}

export class JsonRpcTransport {
  constructor(rpcUrls) {
    this.urls = Array.isArray(rpcUrls) ? rpcUrls : [rpcUrls];
    this.activeIdx = 0;
    this.nextId = 1;
  }

  async call(method, params = []) {
    let lastErr = null;
    for (let attempt = 0; attempt < this.urls.length; attempt++) {
      const idx = (this.activeIdx + attempt) % this.urls.length;
      const url = this.urls[idx];
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: this.nextId++, method, params }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = await res.json();
        if (json.error) throw new Error(json.error.message || 'JSON-RPC error');
        this.activeIdx = idx;
        return json.result;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error('All RPC endpoints failed');
  }
}

export async function fetchVaultSnapshot(rpc, vaultAddr, trackedTokens = []) {
  const vault = toChecksumAddress(vaultAddr);
  const [policyRaw, reqCountRaw, recCountRaw] = await Promise.all([
    rpc.call('eth_call', [{ to: vault, data: fnSelector('policy()') }, 'latest']),
    rpc.call('eth_call', [{ to: vault, data: fnSelector('requestCount()') }, 'latest']),
    rpc.call('eth_call', [{ to: vault, data: fnSelector('recoveryCount()') }, 'latest']),
  ]);
  const policy = decodeWordAddress(normalizeHex(policyRaw), 0);
  const requestCount = Number(decodeWordUint(normalizeHex(reqCountRaw), 0));
  const recoveryCount = Number(decodeWordUint(normalizeHex(recCountRaw), 0));

  const assetsToProbe = [
    { address: ZERO_ADDRESS, symbol: 'ETH', decimals: 18 },
    ...trackedTokens,
  ];
  const assets = [];
  for (const tok of assetsToProbe) {
    const addr = toChecksumAddress(tok.address);
    const activeRaw = await rpc.call('eth_call', [
      { to: vault, data: encodeCall('isAsset(address)', ['address'], [addr]) },
      'latest',
    ]);
    if (decodeWordUint(normalizeHex(activeRaw), 0) === 0n) continue;
    const [balRaw, feeRaw, remRaw, limRaw] = await Promise.all([
      rpc.call('eth_call', [{ to: vault, data: encodeCall('balanceOf(address)', ['address'], [addr]) }, 'latest']),
      rpc.call('eth_call', [{ to: vault, data: encodeCall('claimableFee(address)', ['address'], [addr]) }, 'latest']),
      rpc.call('eth_call', [{ to: policy, data: encodeCall('remaining(address)', ['address'], [addr]) }, 'latest']),
      rpc.call('eth_call', [{ to: policy, data: encodeCall('limitsOf(address)', ['address'], [addr]) }, 'latest']),
    ]);
    const rem = decodePolicyRemaining(remRaw);
    assets.push({
      address: addr,
      symbol: tok.symbol || shortHex(addr),
      decimals: tok.decimals ?? 18,
      balance: decodeWordUint(normalizeHex(balRaw), 0),
      claimableFee: decodeWordUint(normalizeHex(feeRaw), 0),
      dailyRemaining: rem.daily,
      monthlyRemaining: rem.monthly,
      dailyLimit: decodeWordUint(normalizeHex(limRaw), 32),
    });
  }

  let openWithdrawals = 0;
  for (let id = Math.max(0, requestCount - 20); id < requestCount; id++) {
    const reqHex = await rpc.call('eth_call', [{ to: vault, data: encodeCall('getRequest(uint256)', ['uint256'], [id]) }, 'latest']);
    const r = decodeGetRequest(reqHex);
    if (!r.executed && !r.cancelled) openWithdrawals++;
  }

  let pendingRecoveries = 0;
  for (let id = Math.max(0, recoveryCount - 10); id < recoveryCount; id++) {
    const recHex = await rpc.call('eth_call', [{ to: vault, data: encodeCall('getRecovery(uint256)', ['uint256'], [id]) }, 'latest']);
    const rec = decodeGetRecovery(recHex);
    if (!rec.executed && !rec.cancelled) pendingRecoveries++;
  }

  return {
    vault,
    policy,
    requestCount,
    openWithdrawals,
    recoveryCount,
    pendingRecoveries,
    assets,
  };
}

export function computeTvlReport(snapshots, block) {
  const byAsset = new Map();
  for (const snap of snapshots) {
    for (const a of snap.assets) {
      const k = a.address.toLowerCase();
      const prev = byAsset.get(k) || { symbol: a.symbol, address: a.address, decimals: a.decimals, total: 0n };
      prev.total += a.balance;
      byAsset.set(k, prev);
    }
  }
  return {
    schema: 'pqcc/tvl-report/v1',
    observedAt: new Date().toISOString(),
    blockNumber: block.number,
    blockTimestamp: block.timestamp,
    vaultCount: snapshots.length,
    totals: [...byAsset.values()].map((t) => ({
      symbol: t.symbol,
      address: t.address,
      rawUnits: t.total.toString(),
      formatted: formatUnits(t.total, t.decimals, 6),
    })),
    vaults: snapshots.map((s) => ({
      vault: s.vault,
      openWithdrawals: s.openWithdrawals,
      pendingRecoveries: s.pendingRecoveries,
      balances: Object.fromEntries(s.assets.map((a) => [a.symbol, formatUnits(a.balance, a.decimals, 6)])),
    })),
  };
}

export async function dispatchWebhook(webhookUrl, alert) {
  if (!webhookUrl) return false;
  const payload = {
    text: `[PQCC ${alert.severity}] ${alert.code}${alert.vault ? ` (${shortHex(alert.vault)})` : ''}: ${alert.summary}`,
    alert,
  };
  const res = await fetch(webhookUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return res.ok;
}

export class VaultMonitor {
  constructor({ rpc, vaults = [], factory = '', tokens = [], webhookUrl = '', stateFile = '', metricsFile = '' }) {
    this.rpc = rpc;
    this.vaults = vaults.map(toChecksumAddress);
    this.factory = factory ? toChecksumAddress(factory) : '';
    this.tokens = tokens;
    this.webhookUrl = webhookUrl;
    this.stateFile = stateFile;
    this.metricsFile = metricsFile;
    this.lastBlock = null;
    this.fromBlock = null;
  }

  async loadState() {
    if (!this.stateFile) return;
    try {
      const saved = JSON.parse(await readFile(this.stateFile, 'utf8'));
      if (typeof saved.nextFromBlock === 'number') this.fromBlock = saved.nextFromBlock;
      if (saved.lastBlock) this.lastBlock = saved.lastBlock;
    } catch {
      // Fresh cursor
    }
  }

  async saveState(nextFromBlock) {
    if (!this.stateFile) return;
    await writeFile(
      this.stateFile,
      JSON.stringify({ nextFromBlock, lastBlock: this.lastBlock }, null, 2) + '\n',
      'utf8'
    );
  }

  async pollOnce() {
    const rawBlock = await this.rpc.call('eth_getBlockByNumber', ['latest', false]);
    const currBlock = {
      number: Number(BigInt(rawBlock.number)),
      timestamp: Number(BigInt(rawBlock.timestamp)),
      hash: rawBlock.hash,
      parentHash: rawBlock.parentHash,
    };

    const alerts = [];
    alerts.push(...evaluateChainHealth({ prevBlock: this.lastBlock, currBlock }));

    const fromNum = this.fromBlock ?? Math.max(0, currBlock.number - 20);
    const toNum = currBlock.number;
    const addresses = [...this.vaults, ...(this.factory ? [this.factory] : [])];

    if (addresses.length && toNum >= fromNum) {
      const logs = await this.rpc.call('eth_getLogs', [{
        address: addresses.length === 1 ? addresses[0] : addresses,
        fromBlock: `0x${fromNum.toString(16)}`,
        toBlock: `0x${toNum.toString(16)}`,
      }]);
      for (const rawLog of logs || []) {
        const parsed = parseVaultLog(rawLog);
        if (parsed?.event === 'VaultCreated' && !this.vaults.includes(parsed.vault)) {
          this.vaults.push(parsed.vault);
        }
        alerts.push(...evaluateLogAlerts(parsed, { blockTimestamp: currBlock.timestamp }));
      }
    }

    const snapshots = [];
    for (const v of this.vaults) {
      const snap = await fetchVaultSnapshot(this.rpc, v, this.tokens);
      snapshots.push(snap);
      alerts.push(...evaluateStateAnomalies(snap));
    }

    const tvl = computeTvlReport(snapshots, currBlock);
    if (this.metricsFile) {
      await writeFile(this.metricsFile, JSON.stringify(tvl, null, 2) + '\n', 'utf8');
    }

    for (const a of alerts) {
      await dispatchWebhook(this.webhookUrl, a).catch((err) => {
        process.stderr.write(`webhook failed: ${err.message}\n`);
      });
    }

    this.lastBlock = currBlock;
    this.fromBlock = toNum + 1;
    await this.saveState(this.fromBlock);

    return { block: currBlock, alerts, tvl };
  }
}

function parseCliArgs(argv) {
  const opts = {
    rpc: [],
    vaults: [],
    factory: '',
    pollMs: 15_000,
    webhook: process.env.PQCC_ALERT_WEBHOOK || '',
    state: '',
    metrics: '',
    once: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    const next = () => argv[++i];
    if (k === '--rpc') opts.rpc.push(next());
    else if (k === '--vault') opts.vaults.push(next());
    else if (k === '--factory') opts.factory = next();
    else if (k === '--poll-ms') opts.pollMs = Number(next());
    else if (k === '--webhook') opts.webhook = next();
    else if (k === '--state') opts.state = next();
    else if (k === '--metrics') opts.metrics = next();
    else if (k === '--once') opts.once = true;
  }
  return opts;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (!opts.rpc.length) {
    process.stderr.write(
      'Usage: node ops/monitoring/monitor.mjs --rpc <url> [--rpc <backup>] --vault <addr> [--factory <addr>] [--webhook <url>] [--metrics tvl.json] [--state cursor.json] [--poll-ms 15000] [--once]\n'
    );
    process.exit(2);
  }
  const monitor = new VaultMonitor({
    rpc: new JsonRpcTransport(opts.rpc),
    vaults: opts.vaults,
    factory: opts.factory,
    webhookUrl: opts.webhook,
    stateFile: opts.state,
    metricsFile: opts.metrics,
  });
  await monitor.loadState();

  const runTick = async () => {
    try {
      const res = await monitor.pollOnce();
      process.stdout.write(JSON.stringify({ block: res.block.number, alerts: res.alerts.length, totals: res.tvl.totals }) + '\n');
    } catch (err) {
      process.stderr.write(`monitor poll error: ${err.message}\n`);
    }
  };
  await runTick();
  if (!opts.once) {
    setInterval(runTick, opts.pollMs);
  }
}
