#!/usr/bin/env node
// PQCC Post-Deployment & Launch-Limit Verifier (Tasks 9.4, 12.1, 12.3).
// Read-only JSON-RPC checks without any private keys.

import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  decodePolicyLimits,
  decodeWordAddress,
  decodeWordBool,
  decodeWordUint,
  encodeCall,
  fnSelector,
  isAddress,
  normalizeHex,
  toChecksumAddress,
} from '../../site/js/eth.js';
import { JsonRpcTransport } from '../monitoring/monitor.mjs';

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const PARAM_SETS = [44, 65, 87];
const MAX_FEE_RATE_BPS = 25;

async function assertDeployedCode(rpc, addr, label) {
  const checksum = toChecksumAddress(addr);
  if (checksum === ZERO_ADDRESS) {
    throw new Error(`${label} cannot be the zero address`);
  }
  const code = await rpc.call('eth_getCode', [checksum, 'latest']);
  if (!code || code === '0x') {
    throw new Error(`${label} (${checksum}) has no deployed bytecode`);
  }
  return { address: checksum, codeBytes: (code.length - 2) / 2 };
}

async function callView(rpc, to, signature, types = [], values = []) {
  const data = types.length ? encodeCall(signature, types, values) : fnSelector(signature);
  const raw = await rpc.call('eth_call', [{ to, data }, 'latest']);
  const hex = normalizeHex(raw);
  if (!hex) throw new Error(`Empty eth_call response for ${signature} on ${to}`);
  return hex;
}

export function parseAssetCapSpec(spec) {
  const parts = String(spec || '').split(':');
  if (parts.length < 3 || parts.length > 4) {
    throw new Error(`Invalid --cap spec "${spec}"; expected <asset:maxBalanceRaw:maxDailyRaw[:maxLargeRaw]>`);
  }
  const [assetRaw, maxBalRaw, maxDailyRaw, maxLargeRaw] = parts;
  const asset = assetRaw.toUpperCase() === 'ETH' ? ZERO_ADDRESS : toChecksumAddress(assetRaw);
  const parseOptional = (s) => (s === '' || s === '-' || s === undefined ? null : BigInt(s));
  return {
    asset,
    maxBalance: parseOptional(maxBalRaw),
    maxDaily: parseOptional(maxDailyRaw),
    maxLargeThreshold: parseOptional(maxLargeRaw),
  };
}

async function verifyAssetPolicy(rpc, vault, policy, cap) {
  const activeHex = await callView(rpc, vault, 'isAsset(address)', ['address'], [cap.asset]);
  if (!decodeWordBool(activeHex, 0)) {
    throw new Error(`Asset ${cap.asset} is not allowlisted on vault ${vault}`);
  }

  const [balHex, largeHex, limHex] = await Promise.all([
    callView(rpc, vault, 'balanceOf(address)', ['address'], [cap.asset]),
    callView(rpc, vault, 'largeThreshold(address)', ['address'], [cap.asset]),
    callView(rpc, policy, 'limitsOf(address)', ['address'], [cap.asset]),
  ]);

  const balance = decodeWordUint(balHex, 0);
  const largeThreshold = decodeWordUint(largeHex, 0);
  const { txLimit, dailyLimit, monthlyLimit } = decodePolicyLimits(limHex);

  if (txLimit === 0n || txLimit * 2n > dailyLimit) {
    throw new Error(`Invalid PqPolicy txLimit/dailyLimit ratio for ${cap.asset}`);
  }
  if (cap.maxBalance !== null && balance > cap.maxBalance) {
    throw new Error(`Vault balance ${balance} for ${cap.asset} exceeds Gate 0 cap ${cap.maxBalance}`);
  }
  if (cap.maxDaily !== null && dailyLimit > cap.maxDaily) {
    throw new Error(`Daily limit ${dailyLimit} for ${cap.asset} exceeds launch ceiling ${cap.maxDaily}`);
  }
  if (cap.maxLargeThreshold !== null && largeThreshold > cap.maxLargeThreshold) {
    throw new Error(`largeThreshold ${largeThreshold} for ${cap.asset} exceeds ceiling ${cap.maxLargeThreshold}`);
  }

  return {
    asset: cap.asset,
    balance: balance.toString(),
    largeThreshold: largeThreshold.toString(),
    txLimit: txLimit.toString(),
    dailyLimit: dailyLimit.toString(),
    monthlyLimit: monthlyLimit.toString(),
  };
}

export async function verifyProtocolDeployment(
  rpc,
  { factory, expectedVerifiers = {}, vault = '', assetCaps = [] }
) {
  const chainIdHex = await rpc.call('eth_chainId', []);
  const chainId = Number(BigInt(chainIdHex));

  const factoryInfo = await assertDeployedCode(rpc, factory, 'PqVaultFactory');
  const verifiers = {};

  for (const paramSet of PARAM_SETS) {
    const verifierHex = await callView(rpc, factoryInfo.address, 'verifierFor(uint8)', ['uint8'], [paramSet]);
    const verifierAddr = decodeWordAddress(verifierHex, 0);

    if (expectedVerifiers[paramSet]) {
      const expected = toChecksumAddress(expectedVerifiers[paramSet]);
      if (verifierAddr !== expected) {
        throw new Error(`verifierFor(${paramSet}) mismatch: expected ${expected}, got ${verifierAddr}`);
      }
    }

    const vInfo = await assertDeployedCode(rpc, verifierAddr, `Verifier ML-DSA-${paramSet}`);
    let pHex = '';
    try {
      pHex = await callView(rpc, vInfo.address, 'parameter_set()');
    } catch {
      pHex = await callView(rpc, vInfo.address, 'parameterSet()');
    }
    const actualParam = Number(decodeWordUint(pHex, 0));
    if (actualParam !== paramSet) {
      throw new Error(`Verifier ${vInfo.address} returned parameter_set()=${actualParam}, expected ${paramSet}`);
    }
    verifiers[`mldsa${paramSet}`] = {
      address: vInfo.address,
      codeBytes: vInfo.codeBytes,
      parameterSet: actualParam,
    };
  }

  let vaultReport = null;
  if (vault) {
    const vlt = await assertDeployedCode(rpc, vault, 'PqVault');
    const [verHex, threshHex, gThreshHex, polHex, feeHex, recHex] = await Promise.all([
      callView(rpc, vlt.address, 'verifier()'),
      callView(rpc, vlt.address, 'threshold()'),
      callView(rpc, vlt.address, 'guardianThreshold()'),
      callView(rpc, vlt.address, 'policy()'),
      callView(rpc, vlt.address, 'fee()'),
      callView(rpc, vlt.address, 'feeRecipient()'),
    ]);

    const vaultVerifier = decodeWordAddress(verHex, 0);
    const knownVerifiers = Object.values(verifiers).map((v) => v.address);
    if (!knownVerifiers.includes(vaultVerifier)) {
      throw new Error(`Vault ${vlt.address} verifier ${vaultVerifier} is not registered in factory`);
    }

    const threshold = Number(decodeWordUint(threshHex, 0));
    const guardianThreshold = Number(decodeWordUint(gThreshHex, 0));
    if (threshold < 1 || guardianThreshold < 1) {
      throw new Error(`Invalid vault quorum thresholds (${threshold}/${guardianThreshold})`);
    }

    const policyInfo = await assertDeployedCode(rpc, decodeWordAddress(polHex, 0), 'PqPolicy');
    const feeInfo = await assertDeployedCode(rpc, decodeWordAddress(feeHex, 0), 'PqFee');

    const [polVaultHex, feeVaultHex, bpsHex] = await Promise.all([
      callView(rpc, policyInfo.address, 'vault()'),
      callView(rpc, feeInfo.address, 'vault()'),
      callView(rpc, feeInfo.address, 'feeRateBps()'),
    ]);
    if (decodeWordAddress(polVaultHex, 0) !== vlt.address) {
      throw new Error(`PqPolicy ${policyInfo.address} does not point back to vault ${vlt.address}`);
    }
    if (decodeWordAddress(feeVaultHex, 0) !== vlt.address) {
      throw new Error(`PqFee ${feeInfo.address} does not point back to vault ${vlt.address}`);
    }
    const feeRateBps = Number(decodeWordUint(bpsHex, 0));
    if (feeRateBps > MAX_FEE_RATE_BPS) {
      throw new Error(`Fee rate ${feeRateBps} bps exceeds ADR-0009 cap (${MAX_FEE_RATE_BPS} bps)`);
    }

    const assets = [];
    for (const cap of assetCaps) {
      assets.push(await verifyAssetPolicy(rpc, vlt.address, policyInfo.address, cap));
    }

    vaultReport = {
      address: vlt.address,
      verifier: vaultVerifier,
      threshold,
      guardianThreshold,
      policy: policyInfo.address,
      fee: feeInfo.address,
      feeRateBps,
      feeRecipient: decodeWordAddress(recHex, 0),
      assets,
    };
  }

  return {
    schema: 'pqcc/deployment-verification/v1',
    chainId,
    verifiedAt: new Date().toISOString(),
    factory: factoryInfo.address,
    factoryCodeBytes: factoryInfo.codeBytes,
    verifiers,
    vault: vaultReport,
  };
}

function parseCliArgs(argv) {
  const opts = {
    rpc: [],
    factory: '',
    deployment: '',
    expectedVerifiers: {},
    vault: '',
    caps: [],
    out: '',
  };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    const next = () => argv[++i];
    if (k === '--rpc') opts.rpc.push(next());
    else if (k === '--factory') opts.factory = next();
    else if (k === '--deployment') opts.deployment = next();
    else if (k === '--verifier-44') opts.expectedVerifiers[44] = next();
    else if (k === '--verifier-65') opts.expectedVerifiers[65] = next();
    else if (k === '--verifier-87') opts.expectedVerifiers[87] = next();
    else if (k === '--vault') opts.vault = next();
    else if (k === '--cap') opts.caps.push(parseAssetCapSpec(next()));
    else if (k === '--out') opts.out = next();
  }
  return opts;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.deployment) {
    const dep = JSON.parse(await readFile(opts.deployment, 'utf8'));
    opts.factory ||= dep.factory || '';
    opts.vault ||= dep.vault || '';
    for (const p of PARAM_SETS) {
      const addr = dep.verifiers?.[`mldsa${p}`]?.address;
      if (addr && !opts.expectedVerifiers[p]) opts.expectedVerifiers[p] = addr;
    }
  }
  if (!opts.rpc.length || !isAddress(opts.factory)) {
    process.stderr.write(
      'Usage: node ops/deploy/verify_deployment.mjs --rpc <url> --factory <addr> [--deployment deployments/one.json] [--verifier-44 <addr>] [--verifier-65 <addr>] [--verifier-87 <addr>] [--vault <addr>] [--cap <asset:maxBal:maxDaily[:maxLarge]>] [--out report.json]\n'
    );
    process.exit(2);
  }
  try {
    const report = await verifyProtocolDeployment(new JsonRpcTransport(opts.rpc), {
      factory: opts.factory,
      expectedVerifiers: opts.expectedVerifiers,
      vault: opts.vault,
      assetCaps: opts.caps,
    });
    const text = JSON.stringify(report, null, 2) + '\n';
    if (opts.out) await writeFile(opts.out, text, 'utf8');
    process.stdout.write(text);
  } catch (err) {
    process.stderr.write(`deployment verification failed: ${err.message}\n`);
    process.exit(1);
  }
}
