// Main controller for the PQCC Vault Console (site/vault.html).
// Connects pure-JS EVM/ABI primitives, WASM ML-DSA signing (with pq_zeroize),
// and dual Live RPC / Local Sandbox backends.

import {
  computeErc1271Digest,
  computeNewSignersHash,
  computeRecoveryDigest,
  computeRequestDigest,
  encodeCall,
  encodeErc1271Quorum,
  formatUnits,
  hexToBytes,
  isAddress,
  isHex,
  keccak256Hex,
  parseUnits,
  shortHex,
  toChecksumAddress,
  utf8ToBytes,
} from './eth.js';
import {
  buildCastCommand,
  classifyRecoveryStatus,
  classifyRequestStatus,
  DEMO_SANDBOX_IDENTITIES,
  formatSummaryAmount,
  LiveRpcClient,
  NETWORK_PRESETS,
  SandboxVaultEngine,
  ZERO_ADDRESS,
} from './rpc.js';
import {
  encodeCompactIntentQr,
  encodeQr,
  PqQrAssembler,
  renderQrSvg,
} from './qr.js';
import {
  buildSignatureBundle,
  extractSignaturesFromJson,
  generateRandomSeedHex,
  PARAM_SPECS,
  WasmSigner,
} from './wasm-signer.js';

const TIMELOCK_SEC = 48 * 3600;
const MAX_REQUEST_TTL_SEC = 30 * 86400;

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatUtc(sec) {
  if (!sec) return '—';
  return new Date(Number(sec) * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function formatDuration(seconds) {
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

const state = {
  networkId: 'sandbox',
  rpcUrl: '',
  vaultAddress: NETWORK_PRESETS.sandbox.defaultVault,
  customTokens: [],
  wasm: null,
  sandbox: null,
  liveClient: null,
  vaultState: null,
  selectedRequestId: 0,
  queueFilter: 'all',
  inspectorMode: 'execute', // 'execute' | 'cancel'
  quorumSigs: new Map(), // `${reqId}:${mode}` => Array<{ role, label, param, pkHash, publicKey, signature }>
  recoverySigs: [],
  erc1271Sigs: [],
  derivedKey: null, // { param, pkHash, publicKey, publicKeyBytes }
  eoa: null,
};

const $ = (id) => document.getElementById(id);

function showAlert(kind, message, code = '') {
  const el = $('global-alert');
  el.hidden = false;
  el.className = `alert-banner ${kind === 'ok' ? 'alert-banner--ok' : kind === 'err' ? 'alert-banner--err' : ''}`;
  el.innerHTML = `${escapeHtml(message)}${code ? `<code class="alert-banner__code">${escapeHtml(code)}</code>` : ''}`;
}

function hideAlert() {
  $('global-alert').hidden = true;
}

// ---------- Header & Mobile Menu ----------

function initChrome() {
  const header = document.querySelector('[data-header]');
  const onScroll = () => header?.classList.toggle('is-solid', window.scrollY > 40);
  onScroll();
  window.addEventListener('scroll', onScroll, { passive: true });

  const menu = document.querySelector('[data-mobile-menu]');
  const openBtn = document.querySelector('[data-menu-toggle]');
  const closeBtn = document.querySelector('[data-menu-close]');

  const setMenu = (open) => {
    if (!menu || !openBtn) return;
    menu.classList.toggle('is-open', open);
    menu.setAttribute('aria-hidden', String(!open));
    openBtn.setAttribute('aria-expanded', String(open));
    document.body.classList.toggle('is-locked', open);
  };
  openBtn?.addEventListener('click', () => setMenu(true));
  closeBtn?.addEventListener('click', () => setMenu(false));
  menu?.querySelectorAll('a').forEach((a) => a.addEventListener('click', () => setMenu(false)));
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && menu?.classList.contains('is-open')) setMenu(false);
  });

  // Tabs
  document.querySelectorAll('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      document.querySelectorAll('[data-tab]').forEach((b) => {
        const active = b.dataset.tab === target;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-selected', String(active));
      });
      document.querySelectorAll('.tab-panel').forEach((panel) => {
        panel.hidden = panel.id !== `tab-${target}`;
      });
    });
  });
}

// ---------- Network & Backend Management ----------

function populateVaultPresets(netId) {
  const preset = NETWORK_PRESETS[netId];
  const sel = $('vault-preset');
  sel.innerHTML = '';
  const list = preset?.presets || [];
  if (list.length === 0) {
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = 'Enter deployed PqVault address';
    sel.appendChild(opt);
  } else {
    for (const item of list) {
      const opt = document.createElement('option');
      opt.value = item.address;
      opt.textContent = item.label;
      sel.appendChild(opt);
    }
    const customOpt = document.createElement('option');
    customOpt.value = '__custom__';
    customOpt.textContent = 'Custom address…';
    sel.appendChild(customOpt);
  }
}

function updateNetworkChrome() {
  const isLive = state.networkId !== 'sandbox';
  const preset = NETWORK_PRESETS[state.networkId];
  $('rpc-field').hidden = !isLive;
  $('sandbox-strip').hidden = isLive;

  const badge = $('net-status-badge');
  badge.className = `badge ${isLive ? 'badge--ok' : 'badge--warn'}`;
  badge.textContent = isLive ? 'LIVE RPC' : 'SIMULATION';

  const modeChip = document.querySelector('[data-mode-chip]');
  if (modeChip) {
    modeChip.className = `mode-chip ${isLive ? 'mode-chip--live' : 'mode-chip--sim'}`;
    modeChip.textContent = isLive ? `${preset?.label.split(' ')[0] || 'Live'} · RPC` : 'Sandbox · Sim';
  }

  $('finality-l2').textContent = preset?.l2SoftSec || '~0.25s Sequencer';
  $('finality-l1').textContent = preset?.l1FinalitySec || '~13m 48s (Ethereum L1)';
  $('sandbox-identities').hidden = !(state.networkId === 'sandbox' || state.networkId === 'nitro-devnode');
}

async function refreshState() {
  hideAlert();
  try {
    if (state.networkId === 'sandbox') {
      state.vaultState = state.sandbox.snapshot();
    } else {
      const preset = NETWORK_PRESETS[state.networkId] || { chainId: 421614, knownTokens: [] };
      const rpcUrl = $('rpc-url').value.trim();
      const addr = $('vault-address').value.trim();
      if (!isAddress(addr)) {
        showAlert('err', 'Enter a valid 20-byte PqVault address (0x...) to load live state.');
        return;
      }
      state.vaultAddress = toChecksumAddress(addr);
      if (!state.liveClient || state.liveClient.rpcUrl !== rpcUrl || state.liveClient.chainId !== preset.chainId) {
        state.liveClient = new LiveRpcClient({
          rpcUrl,
          chainId: preset.chainId,
          verifierByParam: preset.verifierByParam || {},
          explorerUrl: preset.explorerUrl || '',
        });
        if (state.eoa) state.liveClient.eoa = state.eoa;
      }
      const candidates = [...(preset.knownTokens || []), ...state.customTokens];
      state.vaultState = await state.liveClient.loadVaultState(state.vaultAddress, { extraAssets: candidates });
    }
    syncParamWithVault();
    renderAll();
  } catch (err) {
    showAlert('err', `Failed to load vault state: ${err.message}`);
  }
}

function syncParamWithVault() {
  if (!state.vaultState) return;
  const paramSelect = $('signer-param');
  const p = String(state.vaultState.param || 44);
  if (paramSelect.value !== p && PARAM_SPECS[Number(p)]) {
    paramSelect.value = p;
    deriveSeed();
  }
}

// ---------- WASM Signer & Volatile Seed Operations ----------

async function loadWasmFromUrl() {
  try {
    state.wasm = await WasmSigner.load('./wasm/pqcc_wallet.wasm');
    if (state.sandbox) state.sandbox.wasm = state.wasm;
    $('wasm-status').className = 'badge badge--ok';
    $('wasm-status').textContent = 'WASM Ready · pq_zeroize active';
    $('wasm-sha256').textContent = state.wasm.sha256 || 'Loaded (crypto.subtle unavailable on insecure origin)';
  } catch (err) {
    $('wasm-status').className = 'badge badge--err';
    $('wasm-status').textContent = 'WASM Load Failed';
    showAlert('err', `Cannot load pqcc_wallet.wasm: ${err.message}. Serve site/ via HTTP (python -m http.server).`);
  }
}

function deriveSeed() {
  const seed = $('signer-seed').value.trim();
  const param = Number($('signer-param').value);
  if (!seed) {
    state.derivedKey = null;
    $('derived-pk-hash').textContent = '—';
    $('derived-pk-preview').textContent = '—';
    $('derived-spec').textContent = PARAM_SPECS[param].name;
    $('derived-match-badge').className = 'badge badge--neutral';
    $('derived-match-badge').textContent = 'No seed loaded';
    renderKeyLedger();
    return;
  }
  if (!isHex(seed, 32)) {
    state.derivedKey = null;
    $('derived-pk-hash').textContent = 'Seed must be 32 bytes (64 hex chars)';
    $('derived-pk-preview').textContent = '—';
    $('derived-match-badge').className = 'badge badge--err';
    $('derived-match-badge').textContent = 'Invalid seed format';
    return;
  }
  if (!state.wasm) return;
  try {
    const derived = state.wasm.derivePublicKey(seed, param);
    state.derivedKey = derived;
    $('derived-pk-hash').textContent = derived.pkHash;
    $('derived-pk-preview').textContent = derived.publicKey;
    $('derived-spec').textContent = `${PARAM_SPECS[param].name} · ${derived.publicKeyBytes} B`;
    updateDerivedMatchBadge();
    renderKeyLedger();
  } catch (err) {
    state.derivedKey = null;
    $('derived-match-badge').className = 'badge badge--err';
    $('derived-match-badge').textContent = err.message;
  }
}

function updateDerivedMatchBadge() {
  const badge = $('derived-match-badge');
  if (!state.derivedKey || !state.vaultState) {
    badge.className = 'badge badge--neutral';
    badge.textContent = state.derivedKey ? 'Derived locally' : 'No seed loaded';
    return;
  }
  const target = state.derivedKey.pkHash.toLowerCase();
  const sIdx = state.vaultState.signers.findIndex((h) => h.toLowerCase() === target);
  const gIdx = state.vaultState.guardians.findIndex((h) => h.toLowerCase() === target);
  if (sIdx >= 0) {
    badge.className = 'badge badge--ok';
    badge.textContent = `Active Signer #${sIdx + 1}`;
  } else if (gIdx >= 0) {
    badge.className = 'badge badge--warn';
    badge.textContent = `Guardian #${gIdx + 1}`;
  } else {
    badge.className = 'badge badge--neutral';
    badge.textContent = 'Not registered on vault';
  }
}

function getKeyRole(pkHash) {
  if (!state.vaultState) return null;
  const h = pkHash.toLowerCase();
  const sIdx = state.vaultState.signers.findIndex((x) => x.toLowerCase() === h);
  if (sIdx >= 0) return { role: 'signer', index: sIdx, label: `Signer #${sIdx + 1}` };
  const gIdx = state.vaultState.guardians.findIndex((x) => x.toLowerCase() === h);
  if (gIdx >= 0) return { role: 'guardian', index: gIdx, label: `Guardian #${gIdx + 1}` };
  return null;
}

// ---------- Rendering ----------

function renderAll() {
  const vs = state.vaultState;
  if (!vs) return;

  $('net-chain-readout').textContent = `Chain ${vs.chainId}`;
  $('block-readout').textContent = `Block #${vs.blockNumber}`;
  $('sim-clock').textContent = formatUtc(vs.blockTimestamp);
  $('overview-chain-note').textContent = vs.isLive
    ? `Live RPC · Chain ${vs.chainId} · Block #${vs.blockNumber}`
    : `Sandbox Simulator · Chain ${vs.chainId}`;

  if (state.eoa) {
    $('eoa-btn-label').textContent = shortHex(state.eoa, 6, 4);
    $('eoa-status-text').innerHTML = `EOA gas payer: <strong>${escapeHtml(shortHex(state.eoa, 8, 6))}</strong> (${escapeHtml(formatUnits(vs.eoaEthBalance || 0n, 18, 4))} ETH) — zero vault withdrawal rights.`;
  } else {
    $('eoa-btn-label').textContent = 'Connect EOA';
    $('eoa-status-text').innerHTML = vs.isLive
      ? 'EOA wallet: <strong>Not connected</strong> — reads live RPC; writes emit copyable <code style="font-family:var(--mono)">cast send</code> commands or connect MetaMask.'
      : 'EOA wallet: <strong>Simulated payer</strong> (no MetaMask needed in Sandbox).';
  }

  $('stat-param').textContent = `ML-DSA-${vs.param}`;
  $('stat-verifier').textContent = `Verifier ${shortHex(vs.verifier)} · ${(PARAM_SPECS[vs.param]?.gasEstimate || '~374k')} gas`;
  $('stat-quorum').textContent = `${vs.threshold} / ${vs.signers.length}`;
  $('stat-guardians').textContent = `Guardians ${vs.guardianThreshold} / ${vs.guardians.length} · ${Math.round(vs.timelock / 3600)}h large timelock`;

  const openReqs = vs.requests.filter((r) => !r.executed && !r.cancelled).length;
  const readyReqs = vs.requests.filter((r) => classifyRequestStatus(r, vs.blockTimestamp).code === 'ready').length;
  $('stat-requests').textContent = String(vs.requestCount);
  $('stat-requests-meta').textContent = `${openReqs} open (${readyReqs} ready now)`;

  $('stat-fee').textContent = `${(vs.feeRateBps / 100).toFixed(2)}%`;
  $('stat-fee-recipient').textContent = vs.feeRecipient === ZERO_ADDRESS
    ? 'Disabled (0 bps)'
    : `Recipient ${shortHex(vs.feeRecipient)} · max 25 bps`;
  $('recovery-count-badge').textContent = `${vs.recoveryCount} recover${vs.recoveryCount === 1 ? 'y' : 'ies'}`;
  $('fee-rate-badge').textContent = `${vs.feeRateBps} bps (${(vs.feeRateBps / 100).toFixed(2)}%/yr)`;

  updateDerivedMatchBadge();
  renderAssets();
  renderKeyLedger();
  renderAssetSelectors();
  renderRequestsList();
  renderRequestInspector();
  renderRequestPreview();
  renderFeePanel();
  renderRecoveries();
  renderErc1271();
}

function renderAssets() {
  const vs = state.vaultState;
  const container = $('assets-list');
  if (!vs.assets.length) {
    container.innerHTML = '<div class="empty-state">No known allowlisted assets detected. Enter an ERC-20 address below to probe <code style="font-family:var(--mono)">isAsset(token)</code>.</div>';
    return;
  }

  container.innerHTML = vs.assets
    .map((asset) => {
      const dailyLimit = asset.limits.dailyLimit || 1n;
      const monthlyLimit = asset.limits.monthlyLimit || 1n;
      const dailyPct = Number((asset.spent.daily.spent * 100n) / dailyLimit);
      const monthlyPct = Number((asset.spent.monthly.spent * 100n) / monthlyLimit);

      return `
        <div class="asset-row">
          <div class="asset-row__top">
            <div>
              <div class="asset-row__sym">${escapeHtml(asset.symbol)}</div>
              <div class="asset-row__addr">${asset.isEth ? 'Native ETH (0x0000…0000)' : escapeHtml(asset.address)} · Large timelock threshold &gt; ${escapeHtml(formatUnits(asset.largeThreshold, asset.decimals, 4))} ${escapeHtml(asset.symbol)}</div>
            </div>
            <div class="asset-row__bal">${escapeHtml(formatUnits(asset.balance, asset.decimals, 6))} ${escapeHtml(asset.symbol)}</div>
          </div>
          <div class="policy-bars">
            <div class="policy-metric">
              <span>Per-Tx Cap</span>
              <strong>${escapeHtml(formatUnits(asset.limits.txLimit, asset.decimals, 4))} ${escapeHtml(asset.symbol)}</strong>
              <div class="meter"><div class="meter__fill" style="width: 100%; opacity: 0.25;"></div></div>
            </div>
            <div class="policy-metric">
              <span>24h Remaining</span>
              <strong>${escapeHtml(formatUnits(asset.remaining.daily, asset.decimals, 4))} / ${escapeHtml(formatUnits(asset.limits.dailyLimit, asset.decimals, 4))}</strong>
              <div class="meter"><div class="meter__fill" style="width: ${Math.min(100, dailyPct)}%;"></div></div>
            </div>
            <div class="policy-metric">
              <span>30d Remaining</span>
              <strong>${escapeHtml(formatUnits(asset.remaining.monthly, asset.decimals, 4))} / ${escapeHtml(formatUnits(asset.limits.monthlyLimit, asset.decimals, 4))}</strong>
              <div class="meter"><div class="meter__fill" style="width: ${Math.min(100, monthlyPct)}%;"></div></div>
            </div>
          </div>
        </div>
      `;
    })
    .join('');
}

function renderKeyLedger() {
  const vs = state.vaultState;
  if (!vs) return;
  const derivedHash = state.derivedKey?.pkHash?.toLowerCase() || '';

  const renderGroup = (title, hashes, required, roleName) => `
    <div>
      <div class="key-group__head">
        <span class="micro-label">${escapeHtml(title)}</span>
        <span class="badge badge--neutral">Threshold ${required} of ${hashes.length}</span>
      </div>
      ${hashes
        .map((h, i) => {
          const matched = derivedHash && h.toLowerCase() === derivedHash;
          return `
            <div class="key-row ${matched ? 'key-row--matched' : ''}">
              <span class="key-row__hash">${escapeHtml(roleName)} #${i + 1}: ${escapeHtml(shortHex(h, 12, 10))}</span>
              ${matched ? '<span class="badge badge--ok">Loaded</span>' : ''}
            </div>
          `;
        })
        .join('')}
    </div>
  `;

  $('key-ledger').innerHTML =
    renderGroup('Active Signers (Withdrawal Quorum)', vs.signers, vs.threshold, 'Signer') +
    renderGroup('Immutable Guardians (Cancel / Recovery)', vs.guardians, vs.guardianThreshold, 'Guardian');

  $('module-addresses').innerHTML = `
    <dt>Vault</dt><dd>${escapeHtml(vs.vault)}</dd>
    <dt>Stylus Verifier</dt><dd>${escapeHtml(vs.verifier)}</dd>
    <dt>PqPolicy</dt><dd>${escapeHtml(vs.policy)}</dd>
    <dt>PqFee</dt><dd>${escapeHtml(vs.fee)}</dd>
    <dt>Fee Recipient</dt><dd>${escapeHtml(vs.feeRecipient)}</dd>
  `;
}

function renderAssetSelectors() {
  const vs = state.vaultState;
  const reqSelect = $('req-asset');
  const prevReq = reqSelect.value;
  reqSelect.innerHTML = vs.assets
    .map((a) => `<option value="${escapeHtml(a.address)}">${escapeHtml(a.symbol)} (Avail: ${escapeHtml(formatUnits(a.balance, a.decimals, 4))})</option>`)
    .join('');
  if ([...reqSelect.options].some((o) => o.value === prevReq)) reqSelect.value = prevReq;

  const tokSelect = $('dep-token-select');
  const prevTok = tokSelect.value;
  const erc20s = vs.assets.filter((a) => !a.isEth);
  tokSelect.innerHTML = erc20s.length
    ? erc20s.map((a) => `<option value="${escapeHtml(a.address)}">${escapeHtml(a.symbol)} (${escapeHtml(shortHex(a.address))})</option>`).join('')
    : '<option value="">No ERC-20 tokens loaded</option>';
  if ([...tokSelect.options].some((o) => o.value === prevTok)) tokSelect.value = prevTok;

  const ethAsset = vs.assets.find((a) => a.isEth);
  $('eoa-eth-avail').textContent = `EOA balance: ${ethAsset ? formatUnits(ethAsset.eoaBalance, 18, 4) : '—'} ETH`;

  const selTok = vs.assets.find((a) => a.address.toLowerCase() === tokSelect.value.toLowerCase());
  $('eoa-tok-avail').textContent = selTok
    ? `EOA: ${formatUnits(selTok.eoaBalance, selTok.decimals, 4)} · Allowance: ${formatUnits(selTok.eoaAllowance, selTok.decimals, 4)}`
    : 'Allowance: —';

  $('req-next-id').textContent = `Next ID #${vs.requestCount}`;
  $('rec-next-id').textContent = String(vs.recoveryCount);
  if (!$('req-deadline').value) {
    $('req-deadline').value = String(vs.blockTimestamp + 72 * 3600);
  }
}

function getSigBucket(reqId, mode) {
  const key = `${reqId}:${mode}`;
  if (mode === 'execute' && !state.quorumSigs.has(key) && state.networkId === 'sandbox' && state.sandbox) {
    const pre = state.sandbox.preSeededSignatures.get(reqId);
    if (pre) state.quorumSigs.set(key, [...pre]);
  }
  if (!state.quorumSigs.has(key)) state.quorumSigs.set(key, []);
  return state.quorumSigs.get(key);
}

function renderRequestsList() {
  const vs = state.vaultState;
  const container = $('requests-list');
  const filtered = vs.requests.filter((r) => {
    const st = classifyRequestStatus(r, vs.blockTimestamp).code;
    if (state.queueFilter === 'active') return st === 'ready' || st === 'timelocked';
    if (state.queueFilter === 'closed') return st === 'executed' || st === 'cancelled' || st === 'expired';
    return true;
  });

  if (!filtered.length) {
    container.innerHTML = '<div class="empty-state">No requests match this filter. Switch to “New Withdrawal Request” to create one.</div>';
    return;
  }

  if (!filtered.some((r) => r.id === state.selectedRequestId)) {
    state.selectedRequestId = filtered[0].id;
  }

  container.innerHTML = filtered
    .map((req) => {
      const asset = vs.assets.find((a) => a.address.toLowerCase() === req.asset.toLowerCase());
      const st = classifyRequestStatus(req, vs.blockTimestamp);
      const badgeCls =
        st.code === 'ready' || st.code === 'executed'
          ? 'badge--ok'
          : st.code === 'timelocked'
            ? 'badge--warn'
            : st.code === 'expired'
              ? 'badge--err'
              : 'badge--neutral';

      const collectedExec = getSigBucket(req.id, 'execute').length;
      const timerLabel =
        st.code === 'timelocked'
          ? `Unlocks in ${formatDuration(req.executeAfter - vs.blockTimestamp)}`
          : `Deadline ${formatUtc(req.deadline)}`;

      return `
        <button class="request-card ${req.id === state.selectedRequestId ? 'is-selected' : ''}" type="button" data-select-req="${req.id}">
          <div class="request-card__top">
            <span class="request-card__id">Request #${req.id}</span>
            <span class="badge ${badgeCls}">${escapeHtml(st.label)}</span>
          </div>
          <div class="request-card__amount">${escapeHtml(formatSummaryAmount(req.amount, asset))}</div>
          <div class="request-card__meta">
            <span>To: ${escapeHtml(shortHex(req.to, 8, 6))}</span>
            <span>${escapeHtml(timerLabel)}</span>
            <span>Sigs: ${collectedExec}/${vs.threshold}</span>
          </div>
        </button>
      `;
    })
    .join('');

  container.querySelectorAll('[data-select-req]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.selectedRequestId = Number(btn.dataset.selectReq);
      renderRequestsList();
      renderRequestInspector();
    });
  });
}

function renderRequestInspector() {
  const vs = state.vaultState;
  const el = $('request-inspector');
  const req = vs?.requests.find((r) => r.id === state.selectedRequestId);
  if (!req) {
    el.innerHTML = '<div class="empty-state">Select a withdrawal request from the queue to inspect digests and collect signatures.</div>';
    return;
  }

  const asset = vs.assets.find((a) => a.address.toLowerCase() === req.asset.toLowerCase());
  const st = classifyRequestStatus(req, vs.blockTimestamp);
  const mode = state.inspectorMode;
  const required = mode === 'execute' ? vs.threshold : vs.guardianThreshold;
  const digest = mode === 'execute' ? req.digest : req.cancelDigest;
  const domainTag = mode === 'execute' ? 'PQCC/v1/vault' : 'PQCC/v1/cancel';
  const bucket = getSigBucket(req.id, mode);
  const isClosed = req.executed || req.cancelled;
  const canExecute = st.code === 'ready' && bucket.length >= vs.threshold;
  const canCancel = !isClosed && bucket.length >= vs.guardianThreshold;
  const canExpire = st.code === 'expired';

  el.innerHTML = `
    <div class="panel-card__head">
      <div>
        <span class="micro-label">Request #${req.id} · Nonce ${req.nonce.toString()}</span>
        <h2 class="panel-card__title">${escapeHtml(formatSummaryAmount(req.amount, asset))}</h2>
      </div>
      <div class="queue-filters">
        <button class="chip-btn ${mode === 'execute' ? 'is-active' : ''}" type="button" id="insp-mode-exec">Execute (${vs.threshold}/${vs.signers.length})</button>
        <button class="chip-btn ${mode === 'cancel' ? 'is-active' : ''}" type="button" id="insp-mode-cancel">Guardian Cancel (${vs.guardianThreshold}/${vs.guardians.length})</button>
      </div>
    </div>

    <div class="verify-box">
      <div class="verify-box__title">
        <span>Verify Recipient &amp; Digest Before Signing (§8 #15)</span>
        <span>${escapeHtml(domainTag)}</span>
      </div>
      <dl class="verify-box__grid">
        <dt>Destination</dt>
        <dd><span class="verify-address">${escapeHtml(req.to)}</span></dd>
        <dt>Amount</dt>
        <dd>${escapeHtml(formatSummaryAmount(req.amount, asset))} (${escapeHtml(req.amount.toString())} raw units)</dd>
        <dt>Timelock</dt>
        <dd>${st.code === 'timelocked' ? `Locked until ${escapeHtml(formatUtc(req.executeAfter))} (${escapeHtml(formatDuration(req.executeAfter - vs.blockTimestamp))} left)` : `Cleared (${escapeHtml(formatUtc(req.executeAfter))})`}</dd>
        <dt>Deadline</dt>
        <dd>${escapeHtml(formatUtc(req.deadline))}</dd>
        <dt>Digest</dt>
        <dd>${escapeHtml(digest)}</dd>
      </dl>
    </div>

    <div style="margin-top: 18px;">
      <div class="key-group__head">
        <span class="micro-label">Collected ${mode === 'execute' ? 'Signer' : 'Guardian'} Quorum</span>
        <span class="badge ${bucket.length >= required ? 'badge--ok' : 'badge--warn'}">${bucket.length} / ${required} Verified via WASM</span>
      </div>

      <div class="quorum-sigs">
        ${
          bucket.length
            ? bucket
                .map(
                  (sig, idx) => `
              <div class="sig-item">
                <div class="sig-item__info">
                  <strong>${escapeHtml(sig.label || (mode === 'execute' ? 'Signer' : 'Guardian'))} · ${escapeHtml(shortHex(sig.pkHash, 10, 8))}</strong>
                  <span>ML-DSA-${sig.param} · ${hexToBytes(sig.signature).length} B sig · Verified against digest</span>
                </div>
                <button class="chip-btn" type="button" data-rm-sig="${idx}">Remove</button>
              </div>
            `
                )
                .join('')
            : '<div class="empty-state">No signatures collected for this action yet. Sign locally below or import a co-signer JSON bundle.</div>'
        }
      </div>

      <div class="action-bar">
        <button class="button button--outline-dark button--square" type="button" id="insp-sign-btn" ${isClosed ? 'disabled' : ''}>
          <span>Sign Locally with Active WASM</span>
        </button>
        <button class="chip-btn" type="button" id="insp-qr-btn">Show Air-Gap Intent QR</button>
        <button class="chip-btn" type="button" id="insp-export-btn">Export Quorum JSON</button>
        <button class="chip-btn" type="button" id="insp-copy-digest-btn">Copy Digest</button>
      </div>

      <div id="insp-qr-box" hidden style="margin-top:14px; padding:16px; border:1px solid var(--line); background:#f7f1e5;">
        <div class="panel-card__head" style="padding-bottom:10px;">
          <span class="micro-label" id="insp-qr-meta">PQCCREQ1 Single-Frame QR</span>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <a class="chip-btn" id="insp-open-airgap-link" href="airgap.html" target="_blank" rel="noreferrer">Open in Air-Gap Signer ↗</a>
            <button class="chip-btn" type="button" id="insp-copy-qr-btn">Copy PQCCREQ1</button>
          </div>
        </div>
        <div id="insp-qr-svg" style="width:min(100%, 240px); margin:12px auto 0;"></div>
      </div>

      <details style="margin-top: 14px;">
        <summary style="cursor:pointer; font-family:var(--mono); font-size:9px; letter-spacing:0.12em; text-transform:uppercase; color:var(--muted);">Import Co-Signer Signature (JSON / .json file / PQCC1 QR Frames)</summary>
        <div style="margin-top: 10px; display:flex; flex-direction:column; gap:8px;">
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button class="chip-btn" type="button" id="insp-cam-btn">Scan Animated QR Camera</button>
            <span class="micro-label" id="insp-cam-status" style="align-self:center; color:var(--muted);"></span>
          </div>
          <video id="insp-cam-video" playsinline muted hidden style="width:100%; max-height:220px; background:var(--ink-deep); object-fit:cover;"></video>
          <input class="input input--mono" type="file" id="insp-import-file" accept=".json,.txt">
          <textarea class="textarea textarea--mono" id="insp-import-text" rows="3" placeholder='Paste pqcc/quorum-bundle/v1 JSON, wallet/sign.mjs JSON, or multi-line PQCC1... QR frames'></textarea>
          <div>
            <button class="chip-btn" type="button" id="insp-import-btn">Verify &amp; Merge Signatures</button>
          </div>
        </div>
      </details>

      <div class="action-bar" style="padding-top: 16px; border-top: 1px solid var(--line);">
        ${
          mode === 'execute'
            ? `<button class="button button--sand button--square" type="button" id="insp-exec-btn" ${canExecute ? '' : 'disabled'}><span>Execute Withdrawal</span></button>`
            : `<button class="button button--sand button--square" type="button" id="insp-cancel-btn" ${canCancel ? '' : 'disabled'}><span>Submit Guardian Cancellation</span></button>`
        }
        <button class="button button--outline-dark button--square" type="button" id="insp-expire-btn" ${canExpire ? '' : 'disabled'}>
          <span>Expire &amp; Release Policy</span>
        </button>
      </div>

      <pre class="code-box" id="insp-cli-out" style="margin-top: 12px;" hidden></pre>
    </div>
  `;

  $('insp-mode-exec').onclick = () => {
    state.inspectorMode = 'execute';
    renderRequestInspector();
  };
  $('insp-mode-cancel').onclick = () => {
    state.inspectorMode = 'cancel';
    renderRequestInspector();
  };

  el.querySelectorAll('[data-rm-sig]').forEach((btn) => {
    btn.onclick = () => {
      bucket.splice(Number(btn.dataset.rmSig), 1);
      renderRequestsList();
      renderRequestInspector();
    };
  });

  $('insp-sign-btn').onclick = () => signIntoBucket(req, mode);
  $('insp-copy-digest-btn').onclick = () => copyText(digest, `Copied ${domainTag} digest`);
  $('insp-export-btn').onclick = () => exportBundle(req, mode);
  $('insp-qr-btn').onclick = () => {
    const box = $('insp-qr-box');
    box.hidden = !box.hidden;
    if (box.hidden) return;
    const intentStr = encodeCompactIntentQr({
      chainId: vs.chainId,
      vault: vs.vault,
      action: mode === 'execute' ? 'execute' : 'cancel',
      targetId: req.id,
      asset: req.asset,
      symbol: asset?.symbol || 'ASSET',
      to: req.to,
      amountRaw: req.amount,
      deadline: req.deadline,
      param: vs.param,
      digest,
    });
    const qr = encodeQr(intentStr, { ecLevel: 'M' });
    $('insp-qr-meta').textContent = `PQCCREQ1 · V${qr.version}-M (${qr.size}×${qr.size} · ${intentStr.length} chars)`;
    $('insp-qr-svg').innerHTML = renderQrSvg(qr);
    $('insp-open-airgap-link').href = `airgap.html?intent=${encodeURIComponent(intentStr)}`;
    $('insp-copy-qr-btn').onclick = () => copyText(intentStr, 'Copied PQCCREQ1 intent QR string');
  };
  $('insp-cam-btn').onclick = async () => {
    if (!('BarcodeDetector' in window) || !navigator.mediaDevices?.getUserMedia) {
      $('insp-cam-status').textContent = 'Camera BarcodeDetector unavailable in this browser — paste PQCC1 frames or load .json.';
      return;
    }
    const video = $('insp-cam-video');
    const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
    const assembler = new PqQrAssembler();
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
      video.srcObject = stream;
      video.hidden = false;
      await video.play();
      const scan = async () => {
        if (video.hidden) return;
        let completedPacket = null;
        try {
          const codes = await detector.detect(video);
          for (const c of codes) {
            if (!c.rawValue?.startsWith('PQCC1')) continue;
            const res = assembler.feed(c.rawValue);
            $('insp-cam-status').textContent = `Captured QR frames: ${res.received}/${res.total}`;
            if (res.complete) {
              completedPacket = res.packet;
              break;
            }
          }
        } catch {
          // Wait for next valid frame
        }
        if (completedPacket) {
          stream.getTracks().forEach((t) => t.stop());
          video.hidden = true;
          try {
            const targetBucket = getSigBucket(req.id, mode);
            addVerifiedSignatureToList(targetBucket, {
              sigObj: { ...completedPacket, label: 'Scanned Air-Gap QR' },
              allowedHashes: mode === 'execute' ? vs.signers : vs.guardians,
              requiredParam: vs.param,
              digest,
              expectedRoleLabel: mode === 'execute' ? 'Signer' : 'Guardian',
            });
            renderRequestsList();
            renderRequestInspector();
            showAlert('ok', 'Captured animated PQCC1 QR signature and verified with Stylus core WASM!');
          } catch (err) {
            $('insp-cam-status').textContent = err.message;
            showAlert('err', `QR import failed: ${err.message}`);
          }
          return;
        }
        requestAnimationFrame(scan);
      };
      requestAnimationFrame(scan);
    } catch (err) {
      $('insp-cam-status').textContent = `Camera error: ${err.message}`;
    }
  };
  $('insp-import-file').onchange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    $('insp-import-text').value = await file.text();
  };
  $('insp-import-btn').onclick = () => importIntoBucket(req, mode, $('insp-import-text').value);

  $('insp-exec-btn')?.addEventListener('click', () => submitExecuteWithdrawal(req, bucket));
  $('insp-cancel-btn')?.addEventListener('click', () => submitCancelWithdrawal(req, bucket));
  $('insp-expire-btn').onclick = () => submitExpireWithdrawal(req);
}

function addVerifiedSignatureToList(list, { sigObj, allowedHashes, requiredParam, digest, expectedRoleLabel }) {
  if (!state.wasm) throw new Error('WASM signer not ready');
  const verdict = state.wasm.verifySignature({
    param: sigObj.param || requiredParam,
    publicKeyHex: sigObj.publicKey,
    signatureHex: sigObj.signature,
    digestHex: digest,
  });
  if (!verdict.valid) {
    throw new Error(`Signature invalid against current digest: ${verdict.reason}`);
  }
  if (verdict.param !== requiredParam) {
    throw new Error(`Parameter mismatch: got ML-DSA-${verdict.param}, vault requires ML-DSA-${requiredParam}`);
  }
  const idx = allowedHashes.findIndex((h) => h.toLowerCase() === verdict.pkHash.toLowerCase());
  if (idx < 0) {
    throw new Error(`Key ${shortHex(verdict.pkHash)} is not a registered ${expectedRoleLabel} on this vault`);
  }
  if (list.some((x) => x.pkHash.toLowerCase() === verdict.pkHash.toLowerCase())) {
    throw new Error(`Duplicate signature from ${expectedRoleLabel} #${idx + 1} (${shortHex(verdict.pkHash)})`);
  }
  list.push({
    role: expectedRoleLabel.toLowerCase(),
    label: sigObj.label || `${expectedRoleLabel} #${idx + 1}`,
    param: verdict.param,
    pkHash: verdict.pkHash,
    publicKey: sigObj.publicKey,
    signature: sigObj.signature,
  });
}

function signWithActiveSeed(digest) {
  const seed = $('signer-seed').value.trim();
  const vs = state.vaultState;
  const param = Number($('signer-param').value);
  if (!isHex(seed, 32)) {
    throw new Error('Load or generate a valid 32-byte seed in section 02 (ML-DSA Signer) first.');
  }
  if (vs && param !== vs.param) {
    throw new Error(`Vault verifier expects ML-DSA-${vs.param}, switcher is set to ML-DSA-${param}.`);
  }
  return state.wasm.signDigest(seed, digest, param);
}

function signIntoBucket(req, mode) {
  hideAlert();
  try {
    const vs = state.vaultState;
    const digest = mode === 'execute' ? req.digest : req.cancelDigest;
    const allowed = mode === 'execute' ? vs.signers : vs.guardians;
    const roleLabel = mode === 'execute' ? 'Signer' : 'Guardian';
    const signed = signWithActiveSeed(digest);
    const bucket = getSigBucket(req.id, mode);
    addVerifiedSignatureToList(bucket, {
      sigObj: signed,
      allowedHashes: allowed,
      requiredParam: vs.param,
      digest,
      expectedRoleLabel: roleLabel,
    });
    renderRequestsList();
    renderRequestInspector();
    showAlert('ok', `Added verified ML-DSA-${signed.param} signature from ${shortHex(signed.pkHash)}. WASM memory zeroized.`);
  } catch (err) {
    showAlert('err', err.message);
  }
}

function parseExternalSignatures(rawText) {
  const text = String(rawText || '');
  // Split strictly on newlines so ASCII spaces inside RFC 9285 Base45 QR payloads are preserved.
  const lines = text
    .split(/\r?\n+/)
    .map((l) => l.replace(/^\s+/, ''))
    .filter((l) => l.startsWith('PQCC1'));
  if (lines.length) {
    const assembler = new PqQrAssembler();
    let res = null;
    for (const frame of lines) {
      res = assembler.feed(frame);
    }
    if (!res?.complete) {
      throw new Error(`Incomplete QR frame sequence: received ${res?.received || 0}/${res?.total || '?'} frames`);
    }
    return {
      meta: { digest: res.packet.digest },
      items: [{
        param: res.packet.param,
        publicKey: res.packet.publicKey,
        signature: res.packet.signature,
        label: `Air-Gapped QR (${res.total} frames)`,
      }],
    };
  }
  return extractSignaturesFromJson(text.trim());
}

function importIntoBucket(req, mode, rawText) {
  hideAlert();
  try {
    const vs = state.vaultState;
    const digest = mode === 'execute' ? req.digest : req.cancelDigest;
    const allowed = mode === 'execute' ? vs.signers : vs.guardians;
    const roleLabel = mode === 'execute' ? 'Signer' : 'Guardian';
    const parsed = parseExternalSignatures(rawText);

    if (parsed.meta?.digest && parsed.meta.digest.toLowerCase() !== digest.toLowerCase()) {
      throw new Error(`Bundle digest (${shortHex(parsed.meta.digest)}) does not match Request #${req.id} (${shortHex(digest)})!`);
    }
    const bucket = getSigBucket(req.id, mode);
    let added = 0;
    for (const item of parsed.items) {
      addVerifiedSignatureToList(bucket, {
        sigObj: item,
        allowedHashes: allowed,
        requiredParam: vs.param,
        digest,
        expectedRoleLabel: roleLabel,
      });
      added++;
    }
    renderRequestsList();
    renderRequestInspector();
    showAlert('ok', `Verified and merged ${added} ML-DSA signature(s) via Stylus core WASM.`);
  } catch (err) {
    showAlert('err', `Import failed: ${err.message}`);
  }
}

function exportBundle(req, mode) {
  const vs = state.vaultState;
  const asset = vs.assets.find((a) => a.address.toLowerCase() === req.asset.toLowerCase());
  const bundle = buildSignatureBundle({
    chainId: vs.chainId,
    vault: vs.vault,
    action: mode === 'execute' ? 'executeWithdrawal' : 'cancelWithdrawal',
    targetId: req.id,
    digest: mode === 'execute' ? req.digest : req.cancelDigest,
    param: vs.param,
    summary: {
      asset: req.asset,
      symbol: asset?.symbol || 'TOKEN',
      to: req.to,
      amount: req.amount.toString(),
      deadline: req.deadline,
    },
    entries: getSigBucket(req.id, mode),
  });
  const text = JSON.stringify(bundle, null, 2);
  const blob = new Blob([text], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `pqcc-req-${req.id}-${mode}-quorum.json`;
  a.click();
  URL.revokeObjectURL(a.href);
  copyText(text, 'Exported & copied quorum bundle JSON');
}

// ---------- Transactions & Simulation Execution ----------

async function dispatchVaultTx({ calldata, valueWei = 0n, simAction, successMsg, cliOutputEl = null }) {
  hideAlert();
  if (state.networkId === 'sandbox') {
    const res = simAction();
    await refreshState();
    showAlert('ok', `${successMsg} (Simulated tx ${shortHex(res?.txHash || '0x00')})`);
    return res;
  }
  const result = await state.liveClient.sendTx({
    to: state.vaultState.vault,
    calldata,
    valueWei,
  });
  if (result.submitted) {
    showAlert('ok', `${successMsg} — Transaction broadcast: ${result.txHash}`);
    setTimeout(() => refreshState(), 2500);
  } else {
    if (cliOutputEl) {
      cliOutputEl.hidden = false;
      cliOutputEl.textContent = result.castCommand;
    }
    showAlert(
      'info',
      'Eth simulation succeeded! Connect an injected EVM wallet (EOA) to submit, or run this cast CLI command:',
      result.castCommand
    );
  }
  return result;
}

async function submitExecuteWithdrawal(req, bucket) {
  try {
    const publicKeys = bucket.map((s) => s.publicKey);
    const signatures = bucket.map((s) => s.signature);
    const calldata = encodeCall(
      'executeWithdrawal(uint256,bytes[],bytes[])',
      ['uint256', 'bytes[]', 'bytes[]'],
      [req.id, publicKeys, signatures]
    );
    await dispatchVaultTx({
      calldata,
      cliOutputEl: $('insp-cli-out'),
      successMsg: `Executed withdrawal #${req.id}`,
      simAction: () => state.sandbox.executeWithdrawal({ id: req.id, publicKeys, signatures }),
    });
  } catch (err) {
    showAlert('err', `Execution failed: ${err.message}`);
  }
}

async function submitCancelWithdrawal(req, bucket) {
  try {
    const publicKeys = bucket.map((s) => s.publicKey);
    const signatures = bucket.map((s) => s.signature);
    const calldata = encodeCall(
      'cancelWithdrawal(uint256,bytes[],bytes[])',
      ['uint256', 'bytes[]', 'bytes[]'],
      [req.id, publicKeys, signatures]
    );
    await dispatchVaultTx({
      calldata,
      cliOutputEl: $('insp-cli-out'),
      successMsg: `Cancelled withdrawal #${req.id} (policy budget restored)`,
      simAction: () => state.sandbox.cancelWithdrawal({ id: req.id, publicKeys, signatures }),
    });
  } catch (err) {
    showAlert('err', `Cancel failed: ${err.message}`);
  }
}

async function submitExpireWithdrawal(req) {
  try {
    const calldata = encodeCall('expireWithdrawal(uint256)', ['uint256'], [req.id]);
    await dispatchVaultTx({
      calldata,
      cliOutputEl: $('insp-cli-out'),
      successMsg: `Expired withdrawal #${req.id} and refunded spend policy window`,
      simAction: () => state.sandbox.expireWithdrawal(req.id),
    });
  } catch (err) {
    showAlert('err', `Expire failed: ${err.message}`);
  }
}

// ---------- New Request Preview & Submission ----------

function readNewRequestDraft() {
  const vs = state.vaultState;
  const assetAddr = $('req-asset').value || ZERO_ADDRESS;
  const asset = vs?.assets.find((a) => a.address.toLowerCase() === assetAddr.toLowerCase());
  const rawAmt = $('req-amount').value.trim();
  const toRaw = $('req-to').value.trim();
  const deadline = Number($('req-deadline').value || 0);

  let amount = 0n;
  let amountError = '';
  if (rawAmt) {
    try {
      amount = parseUnits(rawAmt, asset?.decimals ?? 18);
    } catch (e) {
      amountError = e.message;
    }
  }
  const toValid = isAddress(toRaw) && toRaw.toLowerCase() !== ZERO_ADDRESS && toRaw.toLowerCase() !== vs?.vault.toLowerCase();
  const to = isAddress(toRaw) ? toChecksumAddress(toRaw) : toRaw;

  return { asset, assetAddr, amount, amountError, rawAmt, to, toValid, deadline };
}

function renderRequestPreview() {
  const vs = state.vaultState;
  if (!vs) return;
  const draft = readNewRequestDraft();
  $('req-deadline-human').textContent = draft.deadline ? formatUtc(draft.deadline) : 'Invalid timestamp';

  const est = $('req-estimator');
  const grid = $('req-verify-grid');
  if (!draft.asset) return;

  const isLarge = draft.amount > draft.asset.largeThreshold;
  const executeAfter = isLarge ? vs.blockTimestamp + vs.timelock : vs.blockTimestamp;
  const issues = [];
  if (draft.amountError) issues.push(draft.amountError);
  if (draft.amount <= 0n && draft.rawAmt) issues.push('Amount must be positive.');
  if (draft.amount > draft.asset.balance) issues.push('Exceeds vault balance.');
  if (draft.amount > draft.asset.limits.txLimit) issues.push('Exceeds per-tx PqPolicy cap.');
  if (draft.amount > draft.asset.remaining.daily) issues.push('Exceeds 24h PqPolicy cap.');
  if (draft.amount > draft.asset.remaining.monthly) issues.push('Exceeds 30d PqPolicy cap.');
  if (!draft.toValid && $('req-to').value.trim()) issues.push('Recipient cannot be 0x0 or vault itself.');
  if (draft.deadline <= vs.blockTimestamp || draft.deadline <= executeAfter) {
    issues.push(`Deadline must exceed executeAfter (${formatUtc(executeAfter)}).`);
  } else if (draft.deadline > vs.blockTimestamp + MAX_REQUEST_TTL_SEC) {
    issues.push(`Deadline exceeds max 30-day TTL (${formatUtc(vs.blockTimestamp + MAX_REQUEST_TTL_SEC)}).`);
  }

  est.className = `alert-banner ${issues.length ? 'alert-banner--err' : 'alert-banner--ok'}`;
  est.innerHTML = issues.length
    ? `<strong>Policy / Validation Guard:</strong> ${escapeHtml(issues.join(' '))}`
    : isLarge && draft.amount > 0n
      ? `<strong>48h Large-Withdrawal Timelock Applies:</strong> amount exceeds ${escapeHtml(formatSummaryAmount(draft.asset.largeThreshold, draft.asset))}. Request remains cancellable by guardians until ${escapeHtml(formatUtc(executeAfter))}.`
      : `<strong>Instant Execution Window (0s Timelock):</strong> below ${escapeHtml(formatSummaryAmount(draft.asset.largeThreshold, draft.asset))}. Ready immediately once ${vs.threshold}/${vs.signers.length} quorum signs.`;

  let digestText = 'Enter valid recipient and amount to compute requestDigest';
  if (draft.amount > 0n && draft.toValid && draft.deadline > 0) {
    digestText = computeRequestDigest({
      chainId: vs.chainId,
      vault: vs.vault,
      id: vs.requestCount,
      asset: draft.asset.address,
      to: draft.to,
      amount: draft.amount,
      deadline: draft.deadline,
    });
  }

  grid.innerHTML = `
    <dt>Chain / Vault</dt><dd>Chain ${vs.chainId} · ${escapeHtml(vs.vault)}</dd>
    <dt>Request ID</dt><dd>#${vs.requestCount}</dd>
    <dt>Asset &amp; Amt</dt><dd>${escapeHtml(draft.rawAmt || '0')} ${escapeHtml(draft.asset.symbol)} (${escapeHtml(draft.amount.toString())} units)</dd>
    <dt>Recipient</dt><dd><span class="verify-address">${escapeHtml(draft.to || '—')}</span></dd>
    <dt>Deadline</dt><dd>${escapeHtml(formatUtc(draft.deadline))}</dd>
    <dt>requestDigest</dt><dd>${escapeHtml(digestText)}</dd>
  `;
}

async function submitNewRequest() {
  hideAlert();
  const vs = state.vaultState;
  const draft = readNewRequestDraft();
  try {
    if (!draft.asset) throw new Error('Select an allowlisted asset');
    if (draft.amountError || draft.amount <= 0n) throw new Error(draft.amountError || 'Enter a valid amount > 0');
    if (!draft.toValid) throw new Error('Enter a valid non-zero destination address different from vault');

    const executeAfter = draft.amount > draft.asset.largeThreshold ? vs.blockTimestamp + vs.timelock : vs.blockTimestamp;
    if (draft.deadline <= vs.blockTimestamp || draft.deadline <= executeAfter) {
      throw new Error('Deadline must be strictly after executeAfter (use +72h or +7d for large withdrawals)');
    }
    if (draft.deadline > vs.blockTimestamp + MAX_REQUEST_TTL_SEC) {
      throw new Error('Deadline cannot exceed 30 days from current block timestamp (MAX_REQUEST_TTL)');
    }

    const digest = computeRequestDigest({
      chainId: vs.chainId,
      vault: vs.vault,
      id: vs.requestCount,
      asset: draft.asset.address,
      to: draft.to,
      amount: draft.amount,
      deadline: draft.deadline,
    });

    let publicKeyHex;
    let signatureHex;
    const extRaw = $('req-external-sig').value.trim();
    if (extRaw) {
      const imported = parseExternalSignatures(extRaw);
      const first = imported.items[0];
      const check = state.wasm.verifySignature({
        param: vs.param,
        publicKeyHex: first.publicKey,
        signatureHex: first.signature,
        digestHex: digest,
      });
      if (!check.valid) throw new Error(`External signature invalid: ${check.reason}`);
      if (!vs.signers.some((s) => s.toLowerCase() === check.pkHash.toLowerCase())) {
        throw new Error(`External key ${shortHex(check.pkHash)} is not an active vault signer`);
      }
      publicKeyHex = first.publicKey;
      signatureHex = first.signature;
    } else {
      const signed = signWithActiveSeed(digest);
      if (!vs.signers.some((s) => s.toLowerCase() === signed.pkHash.toLowerCase())) {
        throw new Error(`Active local key ${shortHex(signed.pkHash)} is not a registered Signer on this vault.`);
      }
      publicKeyHex = signed.publicKey;
      signatureHex = signed.signature;
    }

    const calldata = encodeCall(
      'requestWithdrawal(address,address,uint256,uint64,bytes,bytes)',
      ['address', 'address', 'uint256', 'uint64', 'bytes', 'bytes'],
      [draft.asset.address, draft.to, draft.amount, draft.deadline, publicKeyHex, signatureHex]
    );
    await dispatchVaultTx({
      calldata,
      cliOutputEl: $('req-cli-box'),
      successMsg: `Created withdrawal request #${vs.requestCount}`,
      simAction: () => {
        const res = state.sandbox.requestWithdrawal({
          asset: draft.asset.address,
          to: draft.to,
          amount: draft.amount,
          deadline: draft.deadline,
          publicKeyHex,
          signatureHex,
        });
        state.selectedRequestId = res.id;
        return res;
      },
    });
    // Switch back to Queue tab cleanly after creation
    document.querySelector('[data-tab="queue"]')?.click();
  } catch (err) {
    showAlert('err', err.message);
  }
}

// ---------- Deposit & Fees ----------

function renderFeePanel() {
  const vs = state.vaultState;
  const el = $('fee-panel-list');
  el.innerHTML = vs.assets
    .map((asset) => {
      const hasClaimable = asset.claimableFee > 0n;
      return `
        <div class="asset-row">
          <div class="asset-row__top">
            <div>
              <div class="asset-row__sym">${escapeHtml(asset.symbol)}</div>
              <div class="asset-row__addr">Deferred claimable: ${escapeHtml(formatUnits(asset.claimableFee, asset.decimals, 6))} ${escapeHtml(asset.symbol)}</div>
            </div>
            <div style="text-align: right;">
              <div class="asset-row__bal">${escapeHtml(formatUnits(asset.pendingFee, asset.decimals, 6))} ${escapeHtml(asset.symbol)}</div>
              <span class="asset-row__addr">Pending pro-rata fee</span>
            </div>
          </div>
          ${
            hasClaimable
              ? `<div class="action-bar"><button class="chip-btn" type="button" data-claim-fee="${escapeHtml(asset.address)}">Claim ${escapeHtml(asset.symbol)} Fee</button></div>`
              : ''
          }
        </div>
      `;
    })
    .join('');

  el.querySelectorAll('[data-claim-fee]').forEach((btn) => {
    btn.onclick = async () => {
      const asset = btn.dataset.claimFee;
      try {
        const calldata = encodeCall('claimFee(address)', ['address'], [asset]);
        await dispatchVaultTx({
          calldata,
          successMsg: 'Claimed deferred fee to feeRecipient',
          simAction: () => {
            const rec = state.sandbox.assets.get(asset.toLowerCase());
            if (!rec || rec.claimableFee === 0n) throw new Error('ZeroAmount()');
            rec.claimableFee = 0n;
            return { txHash: keccak256Hex(utf8ToBytes(`sim-claim-${Date.now()}`)) };
          },
        });
      } catch (err) {
        showAlert('err', err.message);
      }
    };
  });
}

// ---------- Recovery & ERC-1271 ----------

function parseNewSignerHashes() {
  const lines = $('rec-signers')
    .value.split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  for (const h of lines) {
    if (!isHex(h, 32)) throw new Error(`Invalid bytes32 key hash: ${h}`);
  }
  return lines;
}

function renderRecoveries() {
  const vs = state.vaultState;
  const listEl = $('recovery-list');
  if (!vs.recoveries.length) {
    listEl.innerHTML = '<div class="empty-state">No signer recoveries initiated on this vault.</div>';
  } else {
    listEl.innerHTML = vs.recoveries
      .map((rec) => {
        const st = classifyRecoveryStatus(rec, vs.blockTimestamp);
        const closed = rec.executed || rec.cancelled;
        const canExec = st.code === 'ready';
        return `
          <div class="request-card" style="cursor:default; margin-bottom:10px;">
            <div class="request-card__top">
              <span class="request-card__id">Recovery #${rec.id} · Threshold ${rec.newThreshold}</span>
              <span class="badge ${st.code === 'ready' || st.code === 'executed' ? 'badge--ok' : st.code === 'timelocked' ? 'badge--warn' : 'badge--neutral'}">${escapeHtml(st.label)}</span>
            </div>
            <div class="request-card__meta" style="margin-top:8px;">
              <span>newSignersHash: ${escapeHtml(shortHex(rec.newSignersHash, 10, 8))}</span>
              <span>Unlocks: ${escapeHtml(formatUtc(rec.executeAfter))}</span>
            </div>
            ${
              closed
                ? ''
                : `
              <div class="action-bar" style="margin-top:10px;">
                <button class="chip-btn" type="button" data-veto-rec="${rec.id}">Veto (1 Active Signer)</button>
                <button class="chip-btn" type="button" data-exec-rec="${rec.id}" ${canExec ? '' : 'disabled'}>Execute After 7d</button>
              </div>
            `
            }
          </div>
        `;
      })
      .join('');

    listEl.querySelectorAll('[data-veto-rec]').forEach((btn) => {
      btn.onclick = async () => {
        const id = Number(btn.dataset.vetoRec);
        const rec = vs.recoveries.find((r) => r.id === id);
        try {
          const signed = signWithActiveSeed(rec.vetoDigest);
          const calldata = encodeCall(
            'vetoRecovery(uint256,bytes,bytes)',
            ['uint256', 'bytes', 'bytes'],
            [id, signed.publicKey, signed.signature]
          );
          await dispatchVaultTx({
            calldata,
            successMsg: `Vetoed recovery #${id}`,
            simAction: () => state.sandbox.vetoRecovery({ id, publicKeyHex: signed.publicKey, signatureHex: signed.signature }),
          });
        } catch (err) {
          showAlert('err', err.message);
        }
      };
    });

    listEl.querySelectorAll('[data-exec-rec]').forEach((btn) => {
      btn.onclick = async () => {
        const id = Number(btn.dataset.execRec);
        try {
          const newSigners = parseNewSignerHashes();
          const rec = vs.recoveries.find((r) => r.id === id);
          if (!newSigners.length || computeNewSignersHash(newSigners).toLowerCase() !== rec.newSignersHash.toLowerCase()) {
            throw new Error('Paste the matching new signer pkHashes in the box below so their keccak256 matches newSignersHash.');
          }
          const calldata = encodeCall('executeRecovery(uint256,bytes32[])', ['uint256', 'bytes32[]'], [id, newSigners]);
          await dispatchVaultTx({
            calldata,
            successMsg: `Executed recovery #${id} — signer set updated`,
            simAction: () => state.sandbox.executeRecovery({ id, newSigners }),
          });
        } catch (err) {
          showAlert('err', err.message);
        }
      };
    });
  }

  try {
    const newSigners = parseNewSignerHashes();
    const newThresh = Number($('rec-threshold').value || 1);
    $('rec-digest-preview').textContent = newSigners.length
      ? computeRecoveryDigest({ chainId: vs.chainId, vault: vs.vault, id: vs.recoveryCount, newSigners, newThreshold: newThresh })
      : 'Enter new signer pkHashes below';
  } catch (e) {
    $('rec-digest-preview').textContent = e.message;
  }

  $('rec-sigs-list').innerHTML = state.recoverySigs
    .map(
      (s, i) => `
      <div class="sig-item">
        <span>${escapeHtml(s.label)} · ${escapeHtml(shortHex(s.pkHash, 10, 8))}</span>
        <button class="chip-btn" type="button" data-rm-rec-sig="${i}">Remove</button>
      </div>
    `
    )
    .join('');
  $('rec-sigs-list').querySelectorAll('[data-rm-rec-sig]').forEach((b) => {
    b.onclick = () => {
      state.recoverySigs.splice(Number(b.dataset.rmRecSig), 1);
      renderRecoveries();
    };
  });
}

function renderErc1271() {
  const vs = state.vaultState;
  if (!vs) return;
  const mode = $('erc-mode').value;
  const input = $('erc-input').value.trim();

  let digest = '';
  try {
    const baseHash = mode === 'message' ? keccak256Hex(utf8ToBytes(input)) : input;
    if (!isHex(baseHash, 32)) throw new Error('bytes32 hash mode expects 64 hex chars (0x...)');
    digest = computeErc1271Digest({ chainId: vs.chainId, vault: vs.vault, hash: baseHash });
    $('erc-digest-preview').textContent = digest;
  } catch (e) {
    $('erc-digest-preview').textContent = e.message;
  }

  $('erc-sigs-list').innerHTML = state.erc1271Sigs
    .map(
      (s, i) => `
      <div class="sig-item">
        <span>${escapeHtml(s.label)} · ${escapeHtml(shortHex(s.pkHash, 10, 8))}</span>
        <button class="chip-btn" type="button" data-rm-erc-sig="${i}">Remove</button>
      </div>
    `
    )
    .join('');
  $('erc-sigs-list').querySelectorAll('[data-rm-erc-sig]').forEach((b) => {
    b.onclick = () => {
      state.erc1271Sigs.splice(Number(b.dataset.rmErcSig), 1);
      renderErc1271();
    };
  });

  if (state.erc1271Sigs.length) {
    $('erc-blob').textContent = encodeErc1271Quorum(
      state.erc1271Sigs.map((s) => s.publicKey),
      state.erc1271Sigs.map((s) => s.signature)
    );
  } else {
    $('erc-blob').textContent = 'Collect signer signatures above to assemble abi.encode(bytes[], bytes[])';
  }
}

async function copyText(text, okMsg) {
  try {
    await navigator.clipboard.writeText(text);
    showAlert('ok', okMsg);
  } catch {
    showAlert('info', 'Clipboard blocked by browser — copy directly from the panel.');
  }
}

// ---------- Wire Events ----------

function bindEvents() {
  $('network-preset').onchange = async () => {
    state.networkId = $('network-preset').value;
    const preset = NETWORK_PRESETS[state.networkId];
    populateVaultPresets(state.networkId);
    if (preset) {
      $('rpc-url').value = preset.rpcUrl || '';
      if (preset.defaultVault) $('vault-address').value = preset.defaultVault;
    }
    updateNetworkChrome();
    await refreshState();
  };

  $('vault-preset').onchange = async () => {
    const val = $('vault-preset').value;
    if (val && val !== '__custom__') {
      $('vault-address').value = val;
      await refreshState();
    } else if (val === '__custom__') {
      $('vault-address').focus();
    }
  };

  $('load-vault-btn').onclick = () => refreshState();
  $('refresh-state-btn').onclick = () => refreshState();

  const handleConnectEoa = async () => {
    hideAlert();
    try {
      if (state.networkId === 'sandbox') {
        showAlert('info', 'In Sandbox mode, EOA transactions are simulated locally. Switch Environment to Nitro Devnode or Arbitrum to connect MetaMask.');
        return;
      }
      if (!state.liveClient) {
        const preset = NETWORK_PRESETS[state.networkId] || { chainId: 421614 };
        state.liveClient = new LiveRpcClient({ rpcUrl: $('rpc-url').value.trim(), chainId: preset.chainId });
      }
      const { eoa } = await state.liveClient.connectEoa();
      state.eoa = eoa;
      await refreshState();
      showAlert('ok', `EOA connected (${shortHex(eoa)}). Remember: EOAs pay gas only and cannot authorize vault transfers.`);
    } catch (err) {
      showAlert('err', err.message);
    }
  };
  $('connect-eoa-btn').onclick = handleConnectEoa;
  $('connect-eoa-inline-btn').onclick = handleConnectEoa;

  document.querySelectorAll('[data-sim-jump]').forEach((btn) => {
    btn.onclick = () => {
      if (!state.sandbox) return;
      state.sandbox.advanceTime(Number(btn.dataset.simJump));
      refreshState();
    };
  });

  $('sim-reset-btn').onclick = () => {
    if (!state.sandbox) return;
    state.quorumSigs.clear();
    state.recoverySigs = [];
    state.erc1271Sigs = [];
    state.sandbox.reset();
    state.selectedRequestId = 0;
    refreshState();
    showAlert('ok', 'Sandbox reset to clean treasury state with Request #0 ready for 2nd signature.');
  };

  // Signer controls
  $('signer-param').onchange = deriveSeed;
  $('signer-seed').oninput = deriveSeed;
  $('toggle-seed-vis-btn').onclick = () => {
    const inp = $('signer-seed');
    const show = inp.type === 'password';
    inp.type = show ? 'text' : 'password';
    $('toggle-seed-vis-btn').textContent = show ? 'Hide' : 'Show';
  };
  $('random-seed-btn').onclick = () => {
    $('signer-seed').value = generateRandomSeedHex();
    deriveSeed();
  };
  $('clear-seed-btn').onclick = () => {
    $('signer-seed').value = '';
    state.wasm?.zeroize();
    deriveSeed();
    showAlert('ok', `Seed wiped and WASM buffer zeroized (${state.wasm?.isZeroized() ? 'verified zero' : 'done'}).`);
  };

  $('wasm-file-input').onchange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      state.wasm = await WasmSigner.fromBytes(buf, file.name);
      if (state.sandbox) state.sandbox.wasm = state.wasm;
      $('wasm-status').className = 'badge badge--ok';
      $('wasm-status').textContent = `Custom WASM · ${file.name}`;
      $('wasm-sha256').textContent = state.wasm.sha256 || 'Loaded';
      deriveSeed();
    } catch (err) {
      showAlert('err', `Invalid WASM signer binary: ${err.message}`);
    }
  };

  $('copy-pkhash-btn').onclick = () => {
    if (!state.derivedKey) return showAlert('err', 'Derive a seed first');
    copyText(state.derivedKey.pkHash, 'Copied pkHash');
  };
  $('copy-pk-btn').onclick = () => {
    if (!state.derivedKey) return showAlert('err', 'Derive a seed first');
    copyText(
      JSON.stringify({ param: state.derivedKey.param, pk_hash: state.derivedKey.pkHash, public_key: state.derivedKey.publicKey }, null, 2),
      'Copied public key JSON'
    );
  };

  // Queue filters
  $('queue-filters').querySelectorAll('[data-filter]').forEach((btn) => {
    btn.onclick = () => {
      state.queueFilter = btn.dataset.filter;
      $('queue-filters').querySelectorAll('[data-filter]').forEach((b) => b.classList.toggle('is-active', b === btn));
      renderRequestsList();
      renderRequestInspector();
    };
  });

  // Custom asset probe
  $('add-token-btn').onclick = async () => {
    const addr = $('custom-token-input').value.trim();
    if (!isAddress(addr)) return showAlert('err', 'Enter a valid 20-byte ERC-20 address');
    const checksum = toChecksumAddress(addr);
    if (!state.customTokens.some((t) => t.address.toLowerCase() === checksum.toLowerCase())) {
      state.customTokens.push({ address: checksum, symbol: '', name: 'Custom ERC-20', decimals: 18 });
    }
    await refreshState();
    const found = state.vaultState?.assets.some((a) => a.address.toLowerCase() === checksum.toLowerCase());
    if (!found) showAlert('info', `Token ${shortHex(checksum)} is not allowlisted on this immutable vault (isAsset == false).`);
  };

  // New request inputs
  ['req-asset', 'req-amount', 'req-to', 'req-deadline'].forEach((id) => {
    $(id).oninput = renderRequestPreview;
    $(id).onchange = renderRequestPreview;
  });
  document.querySelectorAll('[data-deadline-add]').forEach((btn) => {
    btn.onclick = () => {
      const base = state.vaultState?.blockTimestamp || Math.floor(Date.now() / 1000);
      $('req-deadline').value = String(base + Number(btn.dataset.deadlineAdd));
      renderRequestPreview();
    };
  });
  $('req-max-btn').onclick = () => {
    const assetAddr = $('req-asset').value;
    const asset = state.vaultState?.assets.find((a) => a.address.toLowerCase() === assetAddr.toLowerCase());
    if (!asset) return;
    const caps = [asset.balance, asset.limits.txLimit, asset.remaining.daily, asset.remaining.monthly];
    const minCap = caps.reduce((a, b) => (a < b ? a : b));
    $('req-amount').value = formatUnits(minCap, asset.decimals, asset.decimals);
    renderRequestPreview();
  };
  $('req-sign-submit-btn').onclick = submitNewRequest;
  $('req-show-qr-btn').onclick = () => {
    const vs = state.vaultState;
    const draft = readNewRequestDraft();
    if (!draft.asset || draft.amount <= 0n || !draft.toValid) {
      return showAlert('err', 'Fill valid asset, recipient, and amount first to encode an Air-Gap Request QR');
    }
    const executeAfter = draft.amount > draft.asset.largeThreshold ? vs.blockTimestamp + vs.timelock : vs.blockTimestamp;
    if (draft.deadline <= vs.blockTimestamp || draft.deadline <= executeAfter || draft.deadline > vs.blockTimestamp + MAX_REQUEST_TTL_SEC) {
      return showAlert('err', 'Deadline must be after executeAfter and within 30 days (MAX_REQUEST_TTL)');
    }
    const digest = computeRequestDigest({
      chainId: vs.chainId,
      vault: vs.vault,
      id: vs.requestCount,
      asset: draft.asset.address,
      to: draft.to,
      amount: draft.amount,
      deadline: draft.deadline,
    });
    const intentStr = encodeCompactIntentQr({
      chainId: vs.chainId,
      vault: vs.vault,
      action: 'request',
      targetId: vs.requestCount,
      asset: draft.asset.address,
      symbol: draft.asset.symbol,
      to: draft.to,
      amountRaw: draft.amount,
      deadline: draft.deadline,
      param: vs.param,
      digest,
    });
    const qr = encodeQr(intentStr, { ecLevel: 'M' });
    $('req-qr-box').hidden = false;
    $('req-qr-meta').textContent = `PQCCREQ1 · V${qr.version}-M (${qr.size}×${qr.size} · ${intentStr.length} chars)`;
    $('req-qr-svg').innerHTML = renderQrSvg(qr);
    $('req-open-airgap-link').href = `airgap.html?intent=${encodeURIComponent(intentStr)}`;
    $('req-copy-qr-btn').onclick = () => copyText(intentStr, 'Copied PQCCREQ1 intent QR string');
  };
  $('req-export-digest-btn').onclick = () => {
    const vs = state.vaultState;
    const draft = readNewRequestDraft();
    if (!draft.asset || draft.amount <= 0n || !draft.toValid) {
      return showAlert('err', 'Fill valid asset, recipient, and amount first');
    }
    const digest = computeRequestDigest({
      chainId: vs.chainId,
      vault: vs.vault,
      id: vs.requestCount,
      asset: draft.asset.address,
      to: draft.to,
      amount: draft.amount,
      deadline: draft.deadline,
    });
    copyText(
      JSON.stringify({ schema: 'pqcc/request-digest/v1', chainId: vs.chainId, vault: vs.vault, id: vs.requestCount, param: vs.param, digest }, null, 2),
      'Copied offline requestDigest JSON'
    );
  };

  // Deposit controls
  $('dep-token-select').onchange = renderAssetSelectors;
  $('dep-eth-btn').onclick = async () => {
    try {
      const amount = parseUnits($('dep-eth-amount').value.trim(), 18);
      if (amount <= 0n) throw new Error('Enter positive ETH amount');
      const calldata = encodeCall('deposit()', [], []);
      await dispatchVaultTx({
        calldata,
        valueWei: amount,
        successMsg: `Deposited ${$('dep-eth-amount').value.trim()} ETH into vault`,
        simAction: () => state.sandbox.depositEth(amount),
      });
    } catch (err) {
      showAlert('err', err.message);
    }
  };
  $('approve-token-btn').onclick = async () => {
    try {
      const token = $('dep-token-select').value;
      const asset = state.vaultState.assets.find((a) => a.address.toLowerCase() === token.toLowerCase());
      if (!asset) throw new Error('Select an ERC-20 token');
      const amount = parseUnits($('dep-token-amount').value.trim(), asset.decimals);
      if (state.networkId === 'sandbox') {
        state.sandbox.approveToken(token, amount);
        await refreshState();
        showAlert('ok', `Approved ${formatSummaryAmount(amount, asset)} allowance for vault`);
        return;
      }
      const calldata = encodeCall('approve(address,uint256)', ['address', 'uint256'], [state.vaultState.vault, amount]);
      const res = await state.liveClient.sendTx({ to: token, calldata, simulate: false });
      showAlert(res.submitted ? 'ok' : 'info', res.submitted ? `Approval tx: ${res.txHash}` : 'Run cast CLI for approval:', res.castCommand || '');
    } catch (err) {
      showAlert('err', err.message);
    }
  };
  $('dep-token-btn').onclick = async () => {
    try {
      const token = $('dep-token-select').value;
      const asset = state.vaultState.assets.find((a) => a.address.toLowerCase() === token.toLowerCase());
      if (!asset) throw new Error('Select an ERC-20 token');
      const amount = parseUnits($('dep-token-amount').value.trim(), asset.decimals);
      const calldata = encodeCall('depositToken(address,uint256)', ['address', 'uint256'], [token, amount]);
      await dispatchVaultTx({
        calldata,
        successMsg: `Deposited ${formatSummaryAmount(amount, asset)}`,
        simAction: () => state.sandbox.depositToken(token, amount),
      });
    } catch (err) {
      showAlert('err', err.message);
    }
  };

  // Recovery & ERC-1271
  ['rec-signers', 'rec-threshold'].forEach((id) => {
    $(id).oninput = renderRecoveries;
  });
  $('rec-add-sig-btn').onclick = () => {
    try {
      const vs = state.vaultState;
      const newSigners = parseNewSignerHashes();
      if (!newSigners.length) throw new Error('Enter new signer pkHashes first');
      const newThresh = Number($('rec-threshold').value);
      const digest = computeRecoveryDigest({
        chainId: vs.chainId,
        vault: vs.vault,
        id: vs.recoveryCount,
        newSigners,
        newThreshold: newThresh,
      });
      const signed = signWithActiveSeed(digest);
      addVerifiedSignatureToList(state.recoverySigs, {
        sigObj: signed,
        allowedHashes: vs.guardians,
        requiredParam: vs.param,
        digest,
        expectedRoleLabel: 'Guardian',
      });
      renderRecoveries();
    } catch (err) {
      showAlert('err', err.message);
    }
  };
  $('rec-clear-sigs-btn').onclick = () => {
    state.recoverySigs = [];
    renderRecoveries();
  };
  $('rec-submit-btn').onclick = async () => {
    try {
      const vs = state.vaultState;
      const newSigners = parseNewSignerHashes();
      const newThresh = Number($('rec-threshold').value);
      const pks = state.recoverySigs.map((s) => s.publicKey);
      const sigs = state.recoverySigs.map((s) => s.signature);
      const calldata = encodeCall(
        'initiateRecovery(bytes32[],uint8,bytes[],bytes[])',
        ['bytes32[]', 'uint8', 'bytes[]', 'bytes[]'],
        [newSigners, newThresh, pks, sigs]
      );
      await dispatchVaultTx({
        calldata,
        successMsg: `Initiated signer recovery #${vs.recoveryCount} (7-day timelock started)`,
        simAction: () => state.sandbox.initiateRecovery({ newSigners, newThreshold: newThresh, publicKeys: pks, signatures: sigs }),
      });
      state.recoverySigs = [];
    } catch (err) {
      showAlert('err', err.message);
    }
  };

  ['erc-mode', 'erc-input'].forEach((id) => {
    $(id).oninput = renderErc1271;
    $(id).onchange = renderErc1271;
  });
  $('erc-add-sig-btn').onclick = () => {
    try {
      const vs = state.vaultState;
      const digest = $('erc-digest-preview').textContent.trim();
      if (!isHex(digest, 32)) throw new Error('Provide a valid bytes32 hash or message first');
      const signed = signWithActiveSeed(digest);
      addVerifiedSignatureToList(state.erc1271Sigs, {
        sigObj: signed,
        allowedHashes: vs.signers,
        requiredParam: vs.param,
        digest,
        expectedRoleLabel: 'Signer',
      });
      renderErc1271();
    } catch (err) {
      showAlert('err', err.message);
    }
  };
  $('erc-clear-sigs-btn').onclick = () => {
    state.erc1271Sigs = [];
    renderErc1271();
  };
  $('erc-copy-blob-btn').onclick = () => copyText($('erc-blob').textContent, 'Copied Safe / ERC-1271 quorum signature blob');
  $('erc-verify-btn').onclick = async () => {
    const outEl = $('erc-result');
    try {
      const isRawMessage = $('erc-mode').value === 'message';
      const input = $('erc-input').value.trim();
      const publicKeys = state.erc1271Sigs.map((s) => s.publicKey);
      const signatures = state.erc1271Sigs.map((s) => s.signature);
      const verdict =
        state.networkId === 'sandbox'
          ? state.sandbox.verifyErc1271({ hashOrMessage: input, isRawMessage, publicKeys, signatures })
          : await state.liveClient.verifyErc1271({
              vault: state.vaultState.vault,
              hashOrMessage: input,
              isRawMessage,
              publicKeys,
              signatures,
            });
      outEl.hidden = false;
      outEl.className = `alert-banner ${verdict.valid ? 'alert-banner--ok' : 'alert-banner--err'}`;
      outEl.textContent = verdict.valid
        ? `Valid quorum! Vault returned magic selector ${verdict.magic} (${isRawMessage ? 'Safe v1.4.1 ISignatureValidator' : 'EIP-1271'}).`
        : `Rejected (${verdict.magic}): ${verdict.reason || 'quorum not satisfied'}`;
    } catch (err) {
      outEl.hidden = false;
      outEl.className = 'alert-banner alert-banner--err';
      outEl.textContent = err.message;
    }
  };

  // Factory createVault calldata helper
  $('factory-build-btn').onclick = async () => {
    const out = $('factory-output');
    try {
      const factoryAddr = $('factory-addr').value.trim();
      if (!isAddress(factoryAddr)) throw new Error('Enter a valid PqVaultFactory address');
      const param = Number($('factory-param').value);
      const salt = $('factory-salt').value.trim();
      if (!isHex(salt, 32)) throw new Error('Salt must be 32 bytes (0x...)');
      const signers = $('factory-signers').value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
      const guardians = $('factory-guardians').value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
      if (!signers.length || signers.length > 255 || !guardians.length || guardians.length > 255) {
        throw new Error('Provide 1..255 signer and guardian pkHashes');
      }
      const parsedLimits = $('factory-eth-limits').value.split(',').map((x) => parseUnits(x.trim(), 18));
      if (parsedLimits.length !== 4) throw new Error('Enter 4 comma-separated ETH limits (large, tx, daily, monthly)');
      const [large, txLim, dailyLim, monthlyLim] = parsedLimits;
      if (txLim === 0n || dailyLim === 0n || monthlyLim === 0n || txLim > dailyLim / 2n || dailyLim > monthlyLim) {
        throw new Error('Policy requires non-zero limits with txLimit <= dailyLimit / 2 <= monthlyLimit / 2');
      }
      const thresh = Number($('factory-threshold').value);
      const gThresh = Number($('factory-guardian-threshold').value);
      if (!Number.isInteger(thresh) || thresh < 1 || thresh > signers.length) {
        throw new Error('Invalid signer threshold');
      }
      if (!Number.isInteger(gThresh) || gThresh < 1 || gThresh > guardians.length) {
        throw new Error('Invalid guardian threshold');
      }
      const feeBps = Number($('factory-fee-bps').value);
      if (!Number.isInteger(feeBps) || feeBps < 0 || feeBps > 25) {
        throw new Error('Fee rate must be 0..25 bps');
      }
      const feeRec = toChecksumAddress($('factory-fee-recipient').value.trim());
      if (feeBps > 0 && feeRec === ZERO_ADDRESS) {
        throw new Error('Non-zero fee rate requires a non-zero feeRecipient');
      }

      const calldata = encodeCall(
        'createVault(uint8,bytes32,(bytes32[],uint8,bytes32[],uint8,address[],uint256[],uint256[],uint256[],uint256[],uint16,address))',
        ['uint8', 'bytes32', '(bytes32[],uint8,bytes32[],uint8,address[],uint256[],uint256[],uint256[],uint256[],uint16,address)'],
        [param, salt, [signers, thresh, guardians, gThresh, [ZERO_ADDRESS], [large], [txLim], [dailyLim], [monthlyLim], feeBps, feeRec]]
      );
      const cmd = buildCastCommand({ to: toChecksumAddress(factoryAddr), calldata, rpcUrl: $('rpc-url').value.trim() || '$RPC_URL' });
      out.hidden = false;
      out.textContent = cmd;
      if (state.networkId !== 'sandbox' && state.liveClient?.eip1193) {
        const res = await state.liveClient.sendTx({ to: toChecksumAddress(factoryAddr), calldata });
        if (res.submitted) showAlert('ok', `createVault submitted: ${res.txHash}`);
      }
    } catch (err) {
      out.hidden = false;
      out.textContent = `Error: ${err.message}`;
    }
  };
}

function renderSandboxDemoKeyButtons() {
  const bar = $('sandbox-identities');
  for (const ident of DEMO_SANDBOX_IDENTITIES) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'chip-btn';
    btn.textContent = ident.label.split(' (')[0];
    btn.title = 'Load test-only seed into local WASM signer';
    btn.onclick = () => {
      $('signer-param').value = String(ident.param);
      $('signer-seed').value = ident.seed;
      deriveSeed();
      showAlert('info', `Loaded test key “${ident.label}” into volatile browser memory (Sandbox/Devnode only).`);
    };
    bar.appendChild(btn);
  }
}

// ---------- Boot ----------

async function init() {
  initChrome();
  bindEvents();
  renderSandboxDemoKeyButtons();

  const params = new URLSearchParams(window.location.search);
  const netParam = params.get('network');
  const vaultParam = params.get('vault');
  if (netParam && NETWORK_PRESETS[netParam]) {
    state.networkId = netParam;
    $('network-preset').value = netParam;
  }

  populateVaultPresets(state.networkId);
  const preset = NETWORK_PRESETS[state.networkId];
  $('rpc-url').value = preset?.rpcUrl || '';
  $('vault-address').value = isAddress(vaultParam) ? toChecksumAddress(vaultParam) : (preset?.defaultVault || '');
  updateNetworkChrome();

  await loadWasmFromUrl();
  if (!state.wasm) return;

  state.sandbox = new SandboxVaultEngine(state.wasm);
  // Pre-fill helpful demo defaults for quick testing
  $('factory-signers').value = state.sandbox.signers.join('\n');
  $('factory-guardians').value = state.sandbox.guardians.join('\n');
  $('rec-signers').value = state.sandbox.signers.join('\n');
  $('req-to').value = '0x90F79bf6EB2c4f870365E785982E1f101E93b906';

  await refreshState();
}

init();
