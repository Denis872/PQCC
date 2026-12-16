// Dual backend layer for PQCC Vault UI:
// 1. LiveRpcClient: Ethereum JSON-RPC + optional EIP-1193 wallet (Eoa pays L2 gas only)
// 2. SandboxVaultEngine: Exact in-browser EVM state model matching PqVault/PqPolicy/PqFee,
//    verifying real FIPS 204 ML-DSA signatures via pqcc_wallet.wasm.

import {
  abiEncode,
  bytesToHex,
  computeCancelDigest,
  computeErc1271Digest,
  computeNewSignersHash,
  computeRecoveryDigest,
  computeRecoveryVetoDigest,
  computeRequestDigest,
  computeRotateDigest,
  computeWithdrawDigest,
  decodeBytes32Array,
  decodeGetRecovery,
  decodeGetRequest,
  decodePolicyLimits,
  decodePolicyRemaining,
  decodePolicySpent,
  decodeRevertData,
  decodeString,
  decodeWordAddress,
  decodeWordBool,
  decodeWordUint,
  encodeCall,
  encodeErc1271Quorum,
  fnSelector,
  formatUnits,
  keccak256Hex,
  normalizeAddress,
  toChecksumAddress,
  utf8ToBytes,
} from './eth.js';

export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
export const ERC1271_MAGIC = '0x1626ba7e';
export const SAFE_1271_MAGIC = '0x20c13b0b';
export const ERC1271_INVALID = '0xffffffff';

export const NETWORK_PRESETS = {
  sandbox: {
    id: 'sandbox',
    label: 'Local Sandbox (WASM Sim)',
    chainId: 412346,
    rpcUrl: '',
    explorerUrl: '',
    isLive: false,
    l2SoftSec: '~0.25s',
    l1FinalitySec: '~13m 48s (Ethereum L1 benchmark)',
    defaultVault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
    presets: [
      { label: 'Demo Treasury Vault (ML-DSA-44 · 2-of-3)', address: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574' },
    ],
    knownTokens: [
      { address: ZERO_ADDRESS, symbol: 'ETH', name: 'Ether (Native)', decimals: 18 },
      { address: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', symbol: 'USDC', name: 'USD Coin (Arb)', decimals: 6 },
      { address: '0x912CE59144191C1204E64559FE8253a0e49E6548', symbol: 'ARB', name: 'Arbitrum', decimals: 18 },
    ],
  },
  'nitro-devnode': {
    id: 'nitro-devnode',
    label: 'Nitro Devnode (localhost:8547)',
    chainId: 412346,
    rpcUrl: 'http://localhost:8547',
    explorerUrl: '',
    isLive: true,
    l2SoftSec: '~0.25s',
    l1FinalitySec: 'Local devnode (instant)',
    defaultVault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
    presets: [
      { label: 'Devnode e2e Vault (CLI)', address: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574' },
      { label: 'Devnode e2e Vault (WASM)', address: '0xa39ffa43eba037d67a0f4fe91956038aba0ca386' },
    ],
    verifierByParam: {
      44: '0xda52b25ddb0e3b9cc393b0690ac62245ac772527',
      65: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
      87: '0xe1080224b632a93951a7cfa33eeea9fd81558b5e',
    },
    knownTokens: [
      { address: ZERO_ADDRESS, symbol: 'ETH', name: 'Ether (Native)', decimals: 18 },
    ],
  },
  'arbitrum-sepolia': {
    id: 'arbitrum-sepolia',
    label: 'Arbitrum Sepolia (421614)',
    chainId: 421614,
    rpcUrl: 'https://sepolia-rollup.arbitrum.io/rpc',
    explorerUrl: 'https://sepolia.arbiscan.io',
    isLive: true,
    l2SoftSec: '~0.25s',
    l1FinalitySec: '~13m 48s (Ethereum Sepolia finality)',
    defaultVault: '',
    presets: [],
    knownTokens: [
      { address: ZERO_ADDRESS, symbol: 'ETH', name: 'Sepolia ETH', decimals: 18 },
      { address: '0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d', symbol: 'USDC', name: 'USDC (Sepolia)', decimals: 6 },
    ],
  },
  'arbitrum-one': {
    id: 'arbitrum-one',
    label: 'Arbitrum One (42161)',
    chainId: 42161,
    rpcUrl: 'https://arb1.arbitrum.io/rpc',
    explorerUrl: 'https://arbiscan.io',
    isLive: true,
    l2SoftSec: '~0.25s',
    l1FinalitySec: '~13m 48s (Ethereum L1 finality)',
    defaultVault: '',
    presets: [],
    knownTokens: [
      { address: ZERO_ADDRESS, symbol: 'ETH', name: 'Ether (Native)', decimals: 18 },
      { address: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', symbol: 'USDC', name: 'USD Coin', decimals: 6 },
      { address: '0x912CE59144191C1204E64559FE8253a0e49E6548', symbol: 'ARB', name: 'Arbitrum', decimals: 18 },
      { address: '0x82aF49447D8a07e3bd95BD0d56f35241523fBab1', symbol: 'WETH', name: 'Wrapped Ether', decimals: 18 },
    ],
  },
};

// Deterministic test-only 32-byte seeds used exclusively inside Local Sandbox
// and clearly marked NOT FOR PRODUCTION USE in the UI.
export const DEMO_SANDBOX_IDENTITIES = [
  { role: 'signer', label: 'Signer 1 (Treasury Ops)', param: 44, seed: '0x1111111111111111111111111111111111111111111111111111111111111111' },
  { role: 'signer', label: 'Signer 2 (Cold HSM / Air-gapped)', param: 44, seed: '0x2222222222222222222222222222222222222222222222222222222222222222' },
  { role: 'signer', label: 'Signer 3 (Governance Backup)', param: 44, seed: '0x3333333333333333333333333333333333333333333333333333333333333333' },
  { role: 'guardian', label: 'Guardian 1 (Security Partner)', param: 44, seed: '0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1' },
  { role: 'guardian', label: 'Guardian 2 (Auditor Quorum)', param: 44, seed: '0xa2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2' },
  { role: 'guardian', label: 'Guardian 3 (Counsel Standby)', param: 44, seed: '0xa3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3' },
];

export function buildCastCommand({ to, calldata, valueWei = 0n, rpcUrl }) {
  const rpc = rpcUrl || '$RPC_URL';
  const valPart = valueWei > 0n ? ` --value ${valueWei.toString()}` : '';
  return `cast send ${to} ${calldata}${valPart} --rpc-url ${rpc} --private-key $EOA_KEY`;
}

export function classifyRequestStatus(req, nowSec) {
  if (req.executed) return { code: 'executed', label: 'Executed' };
  if (req.cancelled) return { code: 'cancelled', label: 'Cancelled' };
  if (nowSec >= req.deadline) return { code: 'expired', label: 'Expired (Reclaimable)' };
  if (nowSec < req.executeAfter) return { code: 'timelocked', label: 'Timelocked' };
  return { code: 'ready', label: 'Ready for Quorum' };
}

export function classifyRecoveryStatus(rec, nowSec) {
  if (rec.executed) return { code: 'executed', label: 'Executed' };
  if (rec.cancelled) return { code: 'cancelled', label: 'Vetoed' };
  if (nowSec < rec.executeAfter) return { code: 'timelocked', label: '7-Day Delay' };
  return { code: 'ready', label: 'Ready to Execute' };
}

// ---------- Live Ethereum JSON-RPC + EIP-1193 Client ----------

export class LiveRpcClient {
  constructor({ rpcUrl, chainId, verifierByParam = {}, explorerUrl = '' }) {
    this.rpcUrl = rpcUrl;
    this.chainId = Number(chainId);
    this.rpcChainId = null;
    this.verifierByParam = verifierByParam;
    this.explorerUrl = explorerUrl;
    this.rpcId = 1;
    this.eoa = null;
    this.eip1193 = typeof window !== 'undefined' ? window.ethereum || null : null;
  }

  async rpcCall(method, params = []) {
    if (!this.rpcUrl && !this.eip1193) {
      throw new Error('No RPC endpoint or injected EVM provider available');
    }
    if (this.rpcUrl) {
      const response = await fetch(this.rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: this.rpcId++, method, params }),
      });
      if (!response.ok) throw new Error(`RPC HTTP ${response.status}`);
      const json = await response.json();
      if (json.error) {
        const revert = decodeRevertData(json.error.data);
        throw new Error(revert ? `${revert}: ${json.error.message}` : json.error.message || 'RPC error');
      }
      return json.result;
    }
    return this.eip1193.request({ method, params });
  }

  async ethCall(to, data, valueWei = 0n) {
    const payload = { to, data };
    if (this.eoa) payload.from = this.eoa;
    if (valueWei > 0n) payload.value = `0x${valueWei.toString(16)}`;
    try {
      return await this.rpcCall('eth_call', [payload, 'latest']);
    } catch (err) {
      const revert = decodeRevertData(err?.data);
      throw new Error(revert || err.message || 'eth_call reverted');
    }
  }

  async connectEoa() {
    if (!this.eip1193) {
      throw new Error('No browser wallet (window.ethereum) detected. Connect RPC + use generated cast CLI commands or Sandbox.');
    }
    const accounts = await this.eip1193.request({ method: 'eth_requestAccounts' });
    if (!accounts?.length) throw new Error('No account returned by EOA wallet');
    this.eoa = toChecksumAddress(accounts[0]);
    const hexChain = await this.eip1193.request({ method: 'eth_chainId' });
    return { eoa: this.eoa, walletChainId: Number(BigInt(hexChain)) };
  }

  async sendTx({ to, calldata, valueWei = 0n, simulate = true }) {
    if (simulate) {
      await this.ethCall(to, calldata, valueWei);
    }
    if (!this.eip1193) {
      return {
        submitted: false,
        castCommand: buildCastCommand({ to, calldata, valueWei, rpcUrl: this.rpcUrl }),
        calldata,
        to,
        valueWei,
      };
    }
    if (!this.eoa) {
      await this.connectEoa();
    }
    const walletChainHex = await this.eip1193.request({ method: 'eth_chainId' });
    const walletChain = Number(BigInt(walletChainHex));
    const expectedChain = this.rpcChainId || this.chainId;
    if (walletChain !== expectedChain) {
      throw new Error(`Wallet network is ${walletChain}, expected chain ${expectedChain}`);
    }
    const txParams = {
      from: this.eoa,
      to,
      data: calldata,
      value: valueWei > 0n ? `0x${valueWei.toString(16)}` : '0x0',
    };
    const txHash = await this.eip1193.request({ method: 'eth_sendTransaction', params: [txParams] });
    return { submitted: true, txHash, to, calldata };
  }

  async verifyErc1271({ vault, hashOrMessage, isRawMessage, publicKeys, signatures }) {
    const sigBlob = encodeErc1271Quorum(publicKeys, signatures);
    const calldata = isRawMessage
      ? encodeCall('isValidSignature(bytes,bytes)', ['bytes', 'bytes'], [utf8ToBytes(hashOrMessage), sigBlob])
      : encodeCall('isValidSignature(bytes32,bytes)', ['bytes32', 'bytes'], [hashOrMessage, sigBlob]);
    const res = await this.ethCall(vault, calldata);
    const selector = `0x${String(res || '').slice(2, 10).toLowerCase()}`;
    const expected = isRawMessage ? SAFE_1271_MAGIC : ERC1271_MAGIC;
    return {
      magic: selector,
      valid: selector === expected,
      expected,
      encodedSignature: sigBlob,
    };
  }

  async loadVaultState(vaultAddress, { extraAssets = [], maxRequests = 100 } = {}) {
    const vault = toChecksumAddress(vaultAddress);
    const [
      chainIdHex,
      block,
      verifierRaw,
      thresholdRaw,
      guardianThresholdRaw,
      policyRaw,
      feeRaw,
      feeRecipientRaw,
      timelockRaw,
      recTimelockRaw,
      reqCountRaw,
      recCountRaw,
      signersRaw,
      guardiansRaw,
    ] = await Promise.all([
      this.rpcCall('eth_chainId', []),
      this.rpcCall('eth_getBlockByNumber', ['latest', false]),
      this.ethCall(vault, fnSelector('verifier()')),
      this.ethCall(vault, fnSelector('threshold()')),
      this.ethCall(vault, fnSelector('guardianThreshold()')),
      this.ethCall(vault, fnSelector('policy()')),
      this.ethCall(vault, fnSelector('fee()')),
      this.ethCall(vault, fnSelector('feeRecipient()')),
      this.ethCall(vault, fnSelector('TIMELOCK()')),
      this.ethCall(vault, fnSelector('RECOVERY_TIMELOCK()')),
      this.ethCall(vault, fnSelector('requestCount()')),
      this.ethCall(vault, fnSelector('recoveryCount()')),
      this.ethCall(vault, fnSelector('signers()')),
      this.ethCall(vault, fnSelector('guardians()')),
    ]);

    const chainId = Number(BigInt(chainIdHex));
    this.rpcChainId = chainId;
    const blockNumber = block?.number ? Number(BigInt(block.number)) : 0;
    const blockTimestamp = block?.timestamp ? Number(BigInt(block.timestamp)) : Math.floor(Date.now() / 1000);
    const verifier = decodeWordAddress(verifierRaw.slice(2), 0);
    const policy = decodeWordAddress(policyRaw.slice(2), 0);
    const fee = decodeWordAddress(feeRaw.slice(2), 0);
    const feeRecipient = decodeWordAddress(feeRecipientRaw.slice(2), 0);
    const threshold = Number(decodeWordUint(thresholdRaw.slice(2), 0));
    const guardianThreshold = Number(decodeWordUint(guardianThresholdRaw.slice(2), 0));
    const timelock = Number(decodeWordUint(timelockRaw.slice(2), 0));
    const recoveryTimelock = Number(decodeWordUint(recTimelockRaw.slice(2), 0));
    const requestCount = Number(decodeWordUint(reqCountRaw.slice(2), 0));
    const recoveryCount = Number(decodeWordUint(recCountRaw.slice(2), 0));
    const signers = decodeBytes32Array(signersRaw);
    const guardians = decodeBytes32Array(guardiansRaw);

    let param = await this.#probeVerifierParam(verifier);
    let feeRateBps = 0;
    if (fee !== ZERO_ADDRESS) {
      try {
        const bpsRaw = await this.ethCall(fee, fnSelector('feeRateBps()'));
        feeRateBps = Number(decodeWordUint(bpsRaw.slice(2), 0));
      } catch {
        feeRateBps = 0;
      }
    }

    const candidates = await this.#discoverAssetCandidates(vault, extraAssets, blockNumber);
    const assets = [];
    for (const candidate of candidates) {
      try {
        const activeHex = await this.ethCall(vault, encodeCall('isAsset(address)', ['address'], [candidate.address]));
        if (!decodeWordBool(activeHex.slice(2), 0)) continue;
        const assetInfo = await this.#loadAssetDetail({ vault, policy, fee, feeRateBps, candidate });
        assets.push(assetInfo);
      } catch {
        // Ignore unreachable token candidates
      }
    }

    const reqStart = Math.max(0, requestCount - maxRequests);
    const requests = [];
    for (let id = requestCount - 1; id >= reqStart; id--) {
      const [reqHex, digestHex, cancelHex] = await Promise.all([
        this.ethCall(vault, encodeCall('getRequest(uint256)', ['uint256'], [id])),
        this.ethCall(vault, encodeCall('digestFor(uint256)', ['uint256'], [id])),
        this.ethCall(vault, encodeCall('cancelDigest(uint256)', ['uint256'], [id])),
      ]);
      const parsed = decodeGetRequest(reqHex);
      requests.push({
        id,
        ...parsed,
        digest: digestHex,
        cancelDigest: cancelHex,
      });
    }

    const recoveries = [];
    for (let id = recoveryCount - 1; id >= 0; id--) {
      const [recHex, vetoHex] = await Promise.all([
        this.ethCall(vault, encodeCall('getRecovery(uint256)', ['uint256'], [id])),
        this.ethCall(vault, encodeCall('recoveryVetoDigest(uint256)', ['uint256'], [id])),
      ]);
      recoveries.push({
        id,
        ...decodeGetRecovery(recHex),
        vetoDigest: vetoHex,
      });
    }

    let eoaEthBalance = 0n;
    if (this.eoa) {
      try {
        eoaEthBalance = BigInt(await this.rpcCall('eth_getBalance', [this.eoa, 'latest']));
      } catch {
        eoaEthBalance = 0n;
      }
    }

    return {
      isLive: true,
      chainId,
      blockNumber,
      blockTimestamp,
      vault,
      verifier,
      param,
      policy,
      fee,
      feeRecipient,
      feeRateBps,
      threshold,
      guardianThreshold,
      timelock,
      recoveryTimelock,
      requestCount,
      recoveryCount,
      signers,
      guardians,
      assets,
      requests,
      recoveries,
      eoa: this.eoa,
      eoaEthBalance,
    };
  }

  async #probeVerifierParam(verifier) {
    for (const sig of ['parameter_set()', 'parameterSet()']) {
      try {
        const raw = await this.ethCall(verifier, fnSelector(sig));
        if (raw && raw.length >= 66) {
          const val = Number(decodeWordUint(raw.slice(2), 0));
          if (val === 44 || val === 65 || val === 87) return val;
        }
      } catch {
        // Try alternate ABI selector or known verifier map
      }
    }
    const lower = verifier.toLowerCase();
    for (const [k, addr] of Object.entries(this.verifierByParam || {})) {
      if (addr.toLowerCase() === lower) return Number(k);
    }
    throw new Error(`Cannot determine ML-DSA parameter set for verifier ${verifier}`);
  }

  async #discoverAssetCandidates(vault, extraAssets, blockNumber) {
    const map = new Map();
    for (const item of extraAssets) {
      const addr = toChecksumAddress(item.address);
      map.set(addr.toLowerCase(), { ...item, address: addr });
    }
    // Check Deposited(address,uint256) logs (with smaller block window fallback for restricted RPCs)
    const topic0 = keccak256Hex(utf8ToBytes('Deposited(address,uint256)'));
    for (const span of [100_000, 10_000]) {
      try {
        const fromBlock = blockNumber > span ? `0x${(blockNumber - span).toString(16)}` : '0x0';
        const logs = await this.rpcCall('eth_getLogs', [{ address: vault, topics: [topic0], fromBlock, toBlock: 'latest' }]);
        for (const log of logs || []) {
          if (log.topics?.[1]?.length === 66) {
            const addr = toChecksumAddress(`0x${log.topics[1].slice(26)}`);
            if (!map.has(addr.toLowerCase())) {
              map.set(addr.toLowerCase(), { address: addr, symbol: '', name: 'Discovered ERC-20', decimals: 18 });
            }
          }
        }
        break;
      } catch {
        // Try smaller range or ignore when log ranges are restricted
      }
    }
    return [...map.values()];
  }

  async #loadAssetDetail({ vault, policy, fee, feeRateBps, candidate }) {
    const asset = candidate.address;
    const isEth = asset === ZERO_ADDRESS;
    let symbol = candidate.symbol || (isEth ? 'ETH' : 'TOKEN');
    let decimals = candidate.decimals ?? 18;
    let eoaBalance = 0n;
    let eoaAllowance = 0n;

    if (!isEth) {
      try {
        const [symHex, decHex] = await Promise.all([
          this.ethCall(asset, fnSelector('symbol()')),
          this.ethCall(asset, fnSelector('decimals()')),
        ]);
        const decodedSym = decodeString(symHex);
        if (decodedSym) symbol = decodedSym;
        decimals = Number(decodeWordUint(decHex.slice(2), 0));
      } catch {
        // Keep fallback metadata
      }
      if (this.eoa) {
        try {
          const [balHex, allHex] = await Promise.all([
            this.ethCall(asset, encodeCall('balanceOf(address)', ['address'], [this.eoa])),
            this.ethCall(asset, encodeCall('allowance(address,address)', ['address', 'address'], [this.eoa, vault])),
          ]);
          eoaBalance = decodeWordUint(balHex.slice(2), 0);
          eoaAllowance = decodeWordUint(allHex.slice(2), 0);
        } catch {
          // Ignore wallet ERC-20 read failures
        }
      }
    } else if (this.eoa) {
      try {
        eoaBalance = BigInt(await this.rpcCall('eth_getBalance', [this.eoa, 'latest']));
      } catch {
        eoaBalance = 0n;
      }
    }

    const [balHex, largeHex, claimHex, limitsHex, spentHex, remHex] = await Promise.all([
      this.ethCall(vault, encodeCall('balanceOf(address)', ['address'], [asset])),
      this.ethCall(vault, encodeCall('largeThreshold(address)', ['address'], [asset])),
      this.ethCall(vault, encodeCall('claimableFee(address)', ['address'], [asset])),
      this.ethCall(policy, encodeCall('limitsOf(address)', ['address'], [asset])),
      this.ethCall(policy, encodeCall('spent(address)', ['address'], [asset])),
      this.ethCall(policy, encodeCall('remaining(address)', ['address'], [asset])),
    ]);

    const balance = decodeWordUint(balHex.slice(2), 0);
    const largeThreshold = decodeWordUint(largeHex.slice(2), 0);
    const claimableFee = decodeWordUint(claimHex.slice(2), 0);
    const limits = decodePolicyLimits(limitsHex);
    const spent = decodePolicySpent(spentHex);
    const remaining = decodePolicyRemaining(remHex);

    let pendingFee = 0n;
    let accruedFee = 0n;
    if (fee !== ZERO_ADDRESS && feeRateBps > 0) {
      try {
        const [pendHex, accHex] = await Promise.all([
          this.ethCall(fee, encodeCall('pending(address,uint256)', ['address', 'uint256'], [asset, balance])),
          this.ethCall(fee, encodeCall('accruedOf(address)', ['address'], [asset])),
        ]);
        pendingFee = decodeWordUint(pendHex.slice(2), 0);
        accruedFee = decodeWordUint(accHex.slice(2), 0);
      } catch {
        pendingFee = 0n;
      }
    }

    return {
      address: asset,
      symbol,
      name: candidate.name || symbol,
      decimals,
      isEth,
      balance,
      largeThreshold,
      claimableFee,
      pendingFee,
      accruedFee,
      limits,
      spent,
      remaining,
      eoaBalance,
      eoaAllowance,
    };
  }
}

// ---------- Local Interactive Sandbox Engine ----------

export class SandboxVaultEngine {
  constructor(wasmSigner) {
    this.wasm = wasmSigner;
    this.chainId = 412346;
    this.vault = '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574';
    this.verifier = '0xda52b25ddb0e3b9cc393b0690ac62245ac772527';
    this.policy = '0x7109709ecfa91a80626ff3989d68f67f5b1dd12d';
    this.fee = '0x5615deb798bb3e4dfa0139dfa1b3d433cc23b72f';
    this.feeRecipient = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';
    this.eoa = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
    this.param = 44;
    this.feeRateBps = 10; // 0.10% annual
    this.timelock = 48 * 3600;
    this.recoveryTimelock = 7 * 86400;
    this.threshold = 2;
    this.guardianThreshold = 2;
    this.blockNumber = 18420;
    this.blockTimestamp = Math.floor(Date.now() / 1000);
    this.reset();
  }

  reset() {
    this.blockTimestamp = Math.floor(Date.now() / 1000);
    this.threshold = 2;
    this.guardianThreshold = 2;
    this.signers = [];
    this.guardians = [];

    for (const id of DEMO_SANDBOX_IDENTITIES) {
      const derived = this.wasm.derivePublicKey(id.seed, id.param);
      if (id.role === 'signer') this.signers.push(derived.pkHash);
      else this.guardians.push(derived.pkHash);
    }

    const usdc = '0xaf88d065e77c8cC2239327C5EDb3A432268e5831';
    this.assets = new Map([
      [
        ZERO_ADDRESS,
        {
          address: ZERO_ADDRESS,
          symbol: 'ETH',
          name: 'Ether (Native)',
          decimals: 18,
          isEth: true,
          balance: 18_500000000000000000n,
          largeThreshold: 2_000000000000000000n,
          claimableFee: 0n,
          accruedFee: 0n,
          lastAccruedAt: this.blockTimestamp - 30 * 86400,
          limits: {
            txLimit: 5_000000000000000000n,
            dailyLimit: 12_000000000000000000n,
            monthlyLimit: 30_000000000000000000n,
          },
          dailyWindow: { start: this.blockTimestamp, spent: 0n },
          monthlyWindow: { start: this.blockTimestamp, spent: 0n },
          eoaBalance: 42_000000000000000000n,
          eoaAllowance: 0n,
        },
      ],
      [
        usdc.toLowerCase(),
        {
          address: usdc,
          symbol: 'USDC',
          name: 'USD Coin (Arb)',
          decimals: 6,
          isEth: false,
          balance: 420_000_000000n,
          largeThreshold: 50_000_000000n,
          claimableFee: 0n,
          accruedFee: 0n,
          lastAccruedAt: this.blockTimestamp - 15 * 86400,
          limits: {
            txLimit: 120_000_000000n,
            dailyLimit: 250_000_000000n,
            monthlyLimit: 1_000_000_000000n,
          },
          dailyWindow: { start: this.blockTimestamp, spent: 0n },
          monthlyWindow: { start: this.blockTimestamp, spent: 0n },
          eoaBalance: 150_000_000000n,
          eoaAllowance: 150_000_000000n,
        },
      ],
    ]);

    this.requests = [];
    this.recoveries = [];
    this.rotationNonce = 0;
    this.preSeededSignatures = new Map();

    // Seed Request #0 (ETH payment under largeThreshold, pre-signed by Signer 1 for immediate 2/3 demo)
    const req0 = {
      asset: ZERO_ADDRESS,
      to: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
      amount: 1_250000000000000000n,
      deadline: this.blockTimestamp + 72 * 3600,
    };
    const s1 = DEMO_SANDBOX_IDENTITIES[0];
    const rDigest0 = computeRequestDigest({
      chainId: this.chainId,
      vault: this.vault,
      id: 0,
      asset: req0.asset,
      to: req0.to,
      amount: req0.amount,
      deadline: req0.deadline,
    });
    const reqSig = this.wasm.signDigest(s1.seed, rDigest0, s1.param);
    this.requestWithdrawal({
      ...req0,
      publicKeyHex: reqSig.publicKey,
      signatureHex: reqSig.signature,
    });
    const wDigest0 = computeWithdrawDigest({
      chainId: this.chainId,
      vault: this.vault,
      asset: req0.asset,
      to: req0.to,
      amount: req0.amount,
      nonce: 0,
      deadline: req0.deadline,
    });
    const execSig1 = this.wasm.signDigest(s1.seed, wDigest0, s1.param);
    this.preSeededSignatures.set(0, [{
      role: 'signer',
      label: s1.label,
      param: execSig1.param,
      publicKey: execSig1.publicKey,
      pkHash: execSig1.pkHash,
      signature: execSig1.signature,
    }]);
  }

  advanceTime(seconds) {
    const dt = Number(seconds);
    if (!Number.isFinite(dt) || dt <= 0) throw new Error('Invalid time increment');
    this.blockTimestamp += Math.floor(dt);
    this.blockNumber += Math.max(1, Math.floor(dt / 2));
  }

  #assetRecord(assetAddr) {
    const key = assetAddr.toLowerCase();
    const rec = this.assets.get(key);
    if (!rec) throw new Error('NotAsset()');
    return rec;
  }

  #pendingFeeFor(assetRec) {
    if (this.feeRateBps === 0 || assetRec.balance === 0n) return assetRec.accruedFee;
    const dt = BigInt(Math.max(0, this.blockTimestamp - assetRec.lastAccruedAt));
    const denom = 10_000n * 31_536_000n;
    const added = (assetRec.balance * BigInt(this.feeRateBps) * dt) / denom;
    return assetRec.accruedFee + added;
  }

  #accrueFee(assetRec) {
    assetRec.accruedFee = this.#pendingFeeFor(assetRec);
    assetRec.lastAccruedAt = this.blockTimestamp;
  }

  #effectiveRemaining(assetRec) {
    const dailyUsed = this.blockTimestamp >= assetRec.dailyWindow.start + 86400 ? 0n : assetRec.dailyWindow.spent;
    const monthlyUsed =
      this.blockTimestamp >= assetRec.monthlyWindow.start + 30 * 86400 ? 0n : assetRec.monthlyWindow.spent;
    return {
      daily: assetRec.limits.dailyLimit > dailyUsed ? assetRec.limits.dailyLimit - dailyUsed : 0n,
      monthly: assetRec.limits.monthlyLimit > monthlyUsed ? assetRec.limits.monthlyLimit - monthlyUsed : 0n,
      dailyUsed,
      monthlyUsed,
      dailyStart: this.blockTimestamp >= assetRec.dailyWindow.start + 86400
        ? this.blockTimestamp
        : assetRec.dailyWindow.start,
      monthlyStart: this.blockTimestamp >= assetRec.monthlyWindow.start + 30 * 86400
        ? this.blockTimestamp
        : assetRec.monthlyWindow.start,
    };
  }

  #reservePolicy(assetRec, amount) {
    if (amount > assetRec.limits.txLimit) throw new Error('LimitExceeded(Transaction)');
    if (this.blockTimestamp >= assetRec.dailyWindow.start + 86400) {
      assetRec.dailyWindow = { start: this.blockTimestamp, spent: 0n };
    }
    if (this.blockTimestamp >= assetRec.monthlyWindow.start + 30 * 86400) {
      assetRec.monthlyWindow = { start: this.blockTimestamp, spent: 0n };
    }
    if (assetRec.dailyWindow.spent + amount > assetRec.limits.dailyLimit) throw new Error('LimitExceeded(Daily)');
    if (assetRec.monthlyWindow.spent + amount > assetRec.limits.monthlyLimit) throw new Error('LimitExceeded(Monthly)');
    assetRec.dailyWindow.spent += amount;
    assetRec.monthlyWindow.spent += amount;
    return {
      dailyStart: assetRec.dailyWindow.start,
      monthlyStart: assetRec.monthlyWindow.start,
    };
  }

  #releasePolicy(assetRec, amount, dailyStart, monthlyStart) {
    if (assetRec.dailyWindow.start === dailyStart && this.blockTimestamp < dailyStart + 86400) {
      assetRec.dailyWindow.spent = assetRec.dailyWindow.spent > amount ? assetRec.dailyWindow.spent - amount : 0n;
    }
    if (assetRec.monthlyWindow.start === monthlyStart && this.blockTimestamp < monthlyStart + 30 * 86400) {
      assetRec.monthlyWindow.spent = assetRec.monthlyWindow.spent > amount ? assetRec.monthlyWindow.spent - amount : 0n;
    }
  }

  #checkQuorum(allowedHashes, required, publicKeys, signatures, digest) {
    if (publicKeys.length !== signatures.length) throw new Error('LengthMismatch()');
    if (publicKeys.length < required) throw new Error(`QuorumNotMet(): need ${required}, got ${publicKeys.length}`);
    const seen = new Set();
    const allowedSet = new Set(allowedHashes.map((h) => h.toLowerCase()));

    for (let i = 0; i < publicKeys.length; i++) {
      const verdict = this.wasm.verifySignature({
        param: this.param,
        publicKeyHex: publicKeys[i],
        signatureHex: signatures[i],
        digestHex: digest,
      });
      const keyLower = (verdict.pkHash || '').toLowerCase();
      if (!allowedSet.has(keyLower)) throw new Error('NotSigner()');
      if (seen.has(keyLower)) throw new Error('DuplicateKey()');
      if (!verdict.valid) throw new Error(`BadSignature(): ${verdict.reason}`);
      seen.add(keyLower);
    }
  }

  depositEth(amountWei) {
    if (amountWei <= 0n) throw new Error('ZeroAmount()');
    const rec = this.#assetRecord(ZERO_ADDRESS);
    this.#accrueFee(rec);
    rec.balance += amountWei;
    rec.eoaBalance = rec.eoaBalance > amountWei ? rec.eoaBalance - amountWei : 0n;
    this.blockNumber++;
    return { txHash: keccak256Hex(utf8ToBytes(`sim-dep-${this.blockNumber}-${amountWei}`)) };
  }

  approveToken(token, amount) {
    const rec = this.#assetRecord(token);
    rec.eoaAllowance = amount;
    return { txHash: keccak256Hex(utf8ToBytes(`sim-app-${this.blockNumber}-${amount}`)) };
  }

  depositToken(token, amount) {
    if (amount <= 0n) throw new Error('ZeroAmount()');
    const rec = this.#assetRecord(token);
    if (rec.isEth) throw new Error('NotAsset()');
    if (rec.eoaAllowance < amount) throw new Error('TransferFailed(): allowance too low');
    this.#accrueFee(rec);
    rec.eoaAllowance -= amount;
    rec.eoaBalance = rec.eoaBalance > amount ? rec.eoaBalance - amount : 0n;
    rec.balance += amount;
    this.blockNumber++;
    return { txHash: keccak256Hex(utf8ToBytes(`sim-deptok-${this.blockNumber}-${amount}`)) };
  }

  requestWithdrawal({ asset, to, amount, deadline, publicKeyHex, signatureHex }) {
    const rec = this.#assetRecord(asset);
    const dest = toChecksumAddress(to);
    if (dest === ZERO_ADDRESS || dest.toLowerCase() === this.vault.toLowerCase()) {
      throw new Error('InvalidRecipient()');
    }
    if (amount <= 0n) throw new Error('ZeroAmount()');
    if (amount > rec.balance) throw new Error('InsufficientBalance()');

    let executeAfter = this.blockTimestamp;
    if (amount > rec.largeThreshold) executeAfter = this.blockTimestamp + this.timelock;
    if (
      deadline <= this.blockTimestamp
      || deadline <= executeAfter
      || deadline > this.blockTimestamp + 30 * 86400
      || deadline > 0xffffffffffff
    ) {
      throw new Error('DeadlinePassed()');
    }

    const id = this.requests.length;
    const digest = computeRequestDigest({
      chainId: this.chainId,
      vault: this.vault,
      id,
      asset: rec.address,
      to: dest,
      amount,
      deadline,
    });
    this.#checkQuorum(this.signers, 1, [publicKeyHex], [signatureHex], digest);

    const { dailyStart, monthlyStart } = this.#reservePolicy(rec, amount);
    const wDigest = computeWithdrawDigest({
      chainId: this.chainId,
      vault: this.vault,
      asset: rec.address,
      to: dest,
      amount,
      nonce: id,
      deadline,
    });
    const cDigest = computeCancelDigest({ chainId: this.chainId, vault: this.vault, id });

    this.requests.push({
      id,
      asset: rec.address,
      monthlyStart,
      to: dest,
      amount,
      nonce: BigInt(id),
      deadline,
      executeAfter,
      dailyStart,
      executed: false,
      cancelled: false,
      digest: wDigest,
      cancelDigest: cDigest,
    });
    this.blockNumber++;
    return { id, txHash: keccak256Hex(utf8ToBytes(`sim-req-${id}-${this.blockNumber}`)) };
  }

  executeWithdrawal({ id, publicKeys, signatures }) {
    const req = this.requests[id];
    if (!req) throw new Error('InvalidId()');
    if (req.executed || req.cancelled) throw new Error('AlreadyClosed()');
    if (this.blockTimestamp < req.executeAfter) throw new Error('NotYetExecutable()');
    if (req.deadline <= this.blockTimestamp) throw new Error('DeadlinePassed()');

    this.#checkQuorum(this.signers, this.threshold, publicKeys, signatures, req.digest);

    const rec = this.#assetRecord(req.asset);
    if (req.amount > rec.balance) throw new Error('InsufficientBalance()');
    const feeDue = this.#pendingFeeFor(rec);
    const feePaid = feeDue > rec.balance ? rec.balance : feeDue;
    const payout = rec.balance - req.amount >= feePaid ? req.amount : rec.balance - feePaid;

    req.executed = true;
    rec.balance = rec.balance - payout - feePaid;
    rec.accruedFee = 0n;
    rec.lastAccruedAt = this.blockTimestamp;
    this.blockNumber++;
    return { payout, feePaid, txHash: keccak256Hex(utf8ToBytes(`sim-exec-${id}-${this.blockNumber}`)) };
  }

  cancelWithdrawal({ id, publicKeys, signatures }) {
    const req = this.requests[id];
    if (!req) throw new Error('InvalidId()');
    if (req.executed || req.cancelled) throw new Error('AlreadyClosed()');
    this.#checkQuorum(this.guardians, this.guardianThreshold, publicKeys, signatures, req.cancelDigest);

    req.cancelled = true;
    const rec = this.#assetRecord(req.asset);
    this.#releasePolicy(rec, req.amount, req.dailyStart, req.monthlyStart);
    this.blockNumber++;
    return { txHash: keccak256Hex(utf8ToBytes(`sim-cancel-${id}-${this.blockNumber}`)) };
  }

  expireWithdrawal(id) {
    const req = this.requests[id];
    if (!req) throw new Error('InvalidId()');
    if (req.executed || req.cancelled) throw new Error('AlreadyClosed()');
    if (this.blockTimestamp < req.deadline) throw new Error('NotExpired()');
    req.cancelled = true;
    const rec = this.#assetRecord(req.asset);
    this.#releasePolicy(rec, req.amount, req.dailyStart, req.monthlyStart);
    this.blockNumber++;
    return { txHash: keccak256Hex(utf8ToBytes(`sim-exp-${id}-${this.blockNumber}`)) };
  }

  #validateSignerSet(newSigners, newThreshold) {
    if (!newSigners.length || newSigners.length > 255 || newThreshold < 1 || newThreshold > newSigners.length) {
      throw new Error('InvalidSignerSet()');
    }
    const seen = new Set();
    for (const h of newSigners) {
      const lower = String(h || '').toLowerCase();
      if (/^0x0{64}$/.test(lower) || seen.has(lower)) {
        throw new Error('InvalidSignerSet()');
      }
      seen.add(lower);
    }
  }

  initiateRecovery({ newSigners, newThreshold, publicKeys, signatures }) {
    this.#validateSignerSet(newSigners, newThreshold);
    const id = this.recoveries.length;
    const digest = computeRecoveryDigest({
      chainId: this.chainId,
      vault: this.vault,
      id,
      newSigners,
      newThreshold,
    });
    this.#checkQuorum(this.guardians, this.guardianThreshold, publicKeys, signatures, digest);

    const newSignersHash = computeNewSignersHash(newSigners);
    this.recoveries.push({
      id,
      newSignersHash,
      newSigners: [...newSigners],
      newThreshold: Number(newThreshold),
      executeAfter: this.blockTimestamp + this.recoveryTimelock,
      executed: false,
      cancelled: false,
      vetoDigest: computeRecoveryVetoDigest({ chainId: this.chainId, vault: this.vault, id }),
    });
    this.blockNumber++;
    return { id, txHash: keccak256Hex(utf8ToBytes(`sim-rec-init-${id}-${this.blockNumber}`)) };
  }

  vetoRecovery({ id, publicKeyHex, signatureHex }) {
    const rec = this.recoveries[id];
    if (!rec) throw new Error('InvalidId()');
    if (rec.executed || rec.cancelled) throw new Error('RecoveryClosed()');
    this.#checkQuorum(this.signers, 1, [publicKeyHex], [signatureHex], rec.vetoDigest);
    rec.cancelled = true;
    this.blockNumber++;
    return { txHash: keccak256Hex(utf8ToBytes(`sim-rec-veto-${id}-${this.blockNumber}`)) };
  }

  executeRecovery({ id, newSigners }) {
    const rec = this.recoveries[id];
    if (!rec) throw new Error('InvalidId()');
    if (rec.executed || rec.cancelled) throw new Error('RecoveryClosed()');
    if (this.blockTimestamp < rec.executeAfter) throw new Error('RecoveryNotYetExecutable()');
    if (computeNewSignersHash(newSigners).toLowerCase() !== rec.newSignersHash.toLowerCase()) {
      throw new Error('RecoveryHashMismatch()');
    }
    rec.executed = true;
    this.signers = [...newSigners];
    this.threshold = rec.newThreshold;
    this.blockNumber++;
    return { txHash: keccak256Hex(utf8ToBytes(`sim-rec-exec-${id}-${this.blockNumber}`)) };
  }

  rotateSigners({ newSigners, newThreshold, publicKeys, signatures }) {
    this.#validateSignerSet(newSigners, newThreshold);
    const nonce = this.rotationNonce;
    const digest = computeRotateDigest({
      chainId: this.chainId,
      vault: this.vault,
      nonce,
      newSigners,
      newThreshold,
    });
    this.#checkQuorum(this.signers, this.threshold, publicKeys, signatures, digest);
    this.rotationNonce = nonce + 1;
    this.signers = [...newSigners];
    this.threshold = Number(newThreshold);
    this.blockNumber++;
    return { nonce, txHash: keccak256Hex(utf8ToBytes(`sim-rotate-${nonce}-${this.blockNumber}`)) };
  }

  verifyErc1271({ hashOrMessage, isRawMessage, publicKeys, signatures }) {
    const baseHash = isRawMessage ? keccak256Hex(utf8ToBytes(hashOrMessage)) : hashOrMessage;
    const digest = computeErc1271Digest({ chainId: this.chainId, vault: this.vault, hash: baseHash });
    let valid = true;
    let reason = 'Valid signer quorum';
    try {
      this.#checkQuorum(this.signers, this.threshold, publicKeys, signatures, digest);
    } catch (err) {
      valid = false;
      reason = err.message;
    }
    const expected = isRawMessage ? SAFE_1271_MAGIC : ERC1271_MAGIC;
    return {
      magic: valid ? expected : ERC1271_INVALID,
      expected,
      valid,
      reason,
      digest,
      encodedSignature: encodeErc1271Quorum(publicKeys, signatures),
    };
  }

  snapshot() {
    const assets = [...this.assets.values()].map((a) => {
      const rem = this.#effectiveRemaining(a);
      return {
        address: a.address,
        symbol: a.symbol,
        name: a.name,
        decimals: a.decimals,
        isEth: a.isEth,
        balance: a.balance,
        largeThreshold: a.largeThreshold,
        claimableFee: a.claimableFee,
        pendingFee: this.#pendingFeeFor(a),
        accruedFee: a.accruedFee,
        limits: a.limits,
        spent: {
          daily: { start: rem.dailyStart, spent: rem.dailyUsed },
          monthly: { start: rem.monthlyStart, spent: rem.monthlyUsed },
        },
        remaining: { daily: rem.daily, monthly: rem.monthly },
        eoaBalance: a.eoaBalance,
        eoaAllowance: a.eoaAllowance,
      };
    });

    return {
      isLive: false,
      chainId: this.chainId,
      blockNumber: this.blockNumber,
      blockTimestamp: this.blockTimestamp,
      vault: this.vault,
      verifier: this.verifier,
      param: this.param,
      policy: this.policy,
      fee: this.fee,
      feeRecipient: this.feeRecipient,
      feeRateBps: this.feeRateBps,
      threshold: this.threshold,
      guardianThreshold: this.guardianThreshold,
      timelock: this.timelock,
      recoveryTimelock: this.recoveryTimelock,
      requestCount: this.requests.length,
      recoveryCount: this.recoveries.length,
      signers: [...this.signers],
      guardians: [...this.guardians],
      assets,
      requests: [...this.requests].reverse(),
      recoveries: [...this.recoveries].reverse(),
      eoa: this.eoa,
      eoaEthBalance: this.assets.get(ZERO_ADDRESS).eoaBalance,
    };
  }
}

export function formatSummaryAmount(amount, asset) {
  if (!asset) return String(amount);
  return `${formatUnits(amount, asset.decimals, 6)} ${asset.symbol}`;
}
