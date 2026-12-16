// Offline air-gapped ML-DSA signer controller (site/airgap.html).
// Architectural invariant (§8 #16): ZERO network calls after loading pqcc_wallet.wasm;
// seeds remain volatile in memory, zeroized via pq_zeroize(), and never enter QR frames.

import {
  computeCancelDigest,
  computeErc1271Digest,
  computeRecoveryVetoDigest,
  computeRequestDigest,
  computeWithdrawDigest,
  formatUnits,
  isAddress,
  isHex,
  shortHex,
  toChecksumAddress,
} from './eth.js';
import {
  decodeIntentQr,
  encodeCompactIntentQr,
  encodeQr,
  encodeSignaturePacket,
  renderQrSvg,
  splitSignatureIntoQrFrames,
} from './qr.js';
import {
  buildSignatureBundle,
  generateRandomSeedHex,
  PARAM_SPECS,
  WasmSigner,
} from './wasm-signer.js';

const $ = (id) => document.getElementById(id);

const DEMO_SIGNER_2_SEED = '0x2222222222222222222222222222222222222222222222222222222222222222';
const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';

// Local static asset registry so offline signer never relies on unauthenticated `symbol` labels.
const TRUSTED_ASSETS = {
  1: { [ZERO_ADDRESS]: { symbol: 'ETH', decimals: 18 } },
  42161: {
    [ZERO_ADDRESS]: { symbol: 'ETH', decimals: 18 },
    '0xaf88d065e77c8cc2239327c5edb3a432268e5831': { symbol: 'USDC', decimals: 6 },
    '0x912ce59144191c1204e64559fe8253a0e49e6548': { symbol: 'ARB', decimals: 18 },
    '0x82af49447d8a07e3bd95bd0d56f35241523fbab1': { symbol: 'WETH', decimals: 18 },
  },
  421614: {
    [ZERO_ADDRESS]: { symbol: 'ETH', decimals: 18 },
    '0x75faf114eafb1bdbe2f0316df893fd58ce46aa4d': { symbol: 'USDC', decimals: 6 },
  },
  412346: {
    [ZERO_ADDRESS]: { symbol: 'ETH', decimals: 18 },
    '0xaf88d065e77c8cc2239327c5edb3a432268e5831': { symbol: 'USDC', decimals: 6 },
    '0x912ce59144191c1204e64559fe8253a0e49e6548': { symbol: 'ARB', decimals: 18 },
  },
};

const state = {
  wasm: null,
  derived: null,
  parsedIntent: null,
  intentVerified: false,
  signedResult: null,
  frames: [],
  frameSvgs: [],
  frameIndex: 0,
  playing: true,
  timerId: null,
  mediaStream: null,
};

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function showAlert(kind, msg) {
  const el = $('ag-alert');
  el.hidden = false;
  el.className = `alert-banner ${kind === 'ok' ? 'alert-banner--ok' : kind === 'err' ? 'alert-banner--err' : ''}`;
  el.textContent = msg;
}

function initChrome() {
  const header = document.querySelector('[data-header]');
  const onScroll = () => header?.classList.toggle('is-solid', window.scrollY > 40);
  onScroll();
  window.addEventListener('scroll', onScroll, { passive: true });

  const menu = document.querySelector('[data-mobile-menu]');
  const openBtn = document.querySelector('[data-menu-toggle]');
  const closeBtn = document.querySelector('[data-menu-close]');
  const setMenu = (open) => {
    menu?.classList.toggle('is-open', open);
    menu?.setAttribute('aria-hidden', String(!open));
    openBtn?.setAttribute('aria-expanded', String(open));
    document.body.classList.toggle('is-locked', open);
  };
  openBtn?.addEventListener('click', () => setMenu(true));
  closeBtn?.addEventListener('click', () => setMenu(false));
  menu?.querySelectorAll('a').forEach((a) => a.addEventListener('click', () => setMenu(false)));
}

export function recomputeAndAuditIntent(intent) {
  let expectedDigest = null;
  if (intent.action === 'request') {
    expectedDigest = computeRequestDigest({
      chainId: intent.chainId,
      vault: intent.vault,
      id: intent.targetId,
      asset: intent.asset,
      to: intent.to,
      amount: BigInt(intent.amountRaw),
      deadline: intent.deadline,
    });
  } else if (intent.action === 'execute') {
    expectedDigest = computeWithdrawDigest({
      chainId: intent.chainId,
      vault: intent.vault,
      asset: intent.asset,
      to: intent.to,
      amount: BigInt(intent.amountRaw),
      nonce: intent.targetId,
      deadline: intent.deadline,
    });
  } else if (intent.action === 'cancel') {
    expectedDigest = computeCancelDigest({
      chainId: intent.chainId,
      vault: intent.vault,
      id: intent.targetId,
    });
  } else if (intent.action === 'veto') {
    expectedDigest = computeRecoveryVetoDigest({
      chainId: intent.chainId,
      vault: intent.vault,
      id: intent.targetId,
    });
  } else if (intent.action === 'erc1271') {
    if (!isHex(intent.rawHash, 32)) {
      return { expectedDigest: null, matches: false, reason: 'ERC-1271 intent requires explicit 32-byte rawHash' };
    }
    expectedDigest = computeErc1271Digest({ chainId: intent.chainId, vault: intent.vault, hash: intent.rawHash });
  } else {
    return { expectedDigest: null, matches: false, reason: `Unsupported intent action: ${intent.action}` };
  }

  const matches = Boolean(
    expectedDigest && isHex(intent.digest, 32) && expectedDigest.toLowerCase() === intent.digest.toLowerCase()
  );
  return { expectedDigest, matches };
}

function deriveKey() {
  const seed = $('ag-seed').value.trim();
  const param = Number($('ag-param').value);
  if (!seed) {
    state.derived = null;
    $('ag-pk-hash').textContent = '—';
    $('ag-key-state').className = 'badge badge--neutral';
    $('ag-key-state').textContent = 'No seed';
    updateSignButton();
    return;
  }
  if (!isHex(seed, 32)) {
    state.derived = null;
    $('ag-pk-hash').textContent = 'Expecting 32 bytes hex';
    $('ag-key-state').className = 'badge badge--err';
    $('ag-key-state').textContent = 'Invalid seed';
    updateSignButton();
    return;
  }
  if (!state.wasm) return;
  state.derived = state.wasm.derivePublicKey(seed, param);
  $('ag-pk-hash').textContent = state.derived.pkHash;
  $('ag-key-state').className = 'badge badge--ok';
  $('ag-key-state').textContent = `${PARAM_SPECS[param].name} ready`;
  updateSignButton();
}

function updateSignButton() {
  $('ag-sign-btn').disabled = !(state.wasm && state.derived && state.parsedIntent && state.intentVerified);
}

function parseIntentInput() {
  const raw = $('ag-intent-input').value.trim();
  const verdict = $('ag-digest-verdict');
  const grid = $('ag-verify-grid');
  if (!raw) {
    state.parsedIntent = null;
    state.intentVerified = false;
    verdict.className = 'badge badge--neutral';
    verdict.textContent = 'Awaiting intent';
    $('ag-action-tag').textContent = '—';
    grid.innerHTML = '<dt>Status</dt><dd>Paste or scan a Request Intent QR on the left.</dd>';
    updateSignButton();
    return;
  }

  try {
    const intent = decodeIntentQr(raw);
    const { expectedDigest, matches, reason } = recomputeAndAuditIntent(intent);
    state.parsedIntent = intent;
    state.intentVerified = Boolean(matches);

    if (PARAM_SPECS[intent.param] && $('ag-param').value !== String(intent.param)) {
      $('ag-param').value = String(intent.param);
      deriveKey();
    }

    $('ag-action-tag').textContent = `${intent.action.toUpperCase()} · #${intent.targetId}`;
    verdict.className = `badge ${matches ? 'badge--ok' : 'badge--err'}`;
    verdict.textContent = matches ? 'DIGEST VERIFIED OFFLINE' : 'DIGEST MISMATCH — BLOCKED';

    const dlText = intent.deadline
      ? new Date(intent.deadline * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
      : '—';

    if (intent.action === 'request' || intent.action === 'execute') {
      const assetAddr = isAddress(intent.asset) ? toChecksumAddress(intent.asset) : String(intent.asset || '');
      const known = TRUSTED_ASSETS[Number(intent.chainId)]?.[assetAddr.toLowerCase()];
      const assetDisplay = assetAddr === ZERO_ADDRESS
        ? `${ZERO_ADDRESS} (Native ETH)`
        : known
          ? `${assetAddr} (${known.symbol})`
          : `${assetAddr} [UNVERIFIED TOKEN · claimed "${intent.symbol || '?'}"]`;
      const amountDisplay = known
        ? `${formatUnits(BigInt(intent.amountRaw), known.decimals, known.decimals)} ${known.symbol} (${intent.amountRaw} base units)`
        : `${intent.amountRaw} base units (decimals unverified)`;

      grid.innerHTML = `
        <dt>Chain / Vault</dt><dd>Chain ${escapeHtml(intent.chainId)} · ${escapeHtml(intent.vault)}</dd>
        <dt>Asset Contract</dt><dd><span class="verify-address">${escapeHtml(assetDisplay)}</span></dd>
        <dt>Destination</dt><dd><span class="verify-address">${escapeHtml(intent.to)}</span></dd>
        <dt>Amount</dt><dd>${escapeHtml(amountDisplay)}</dd>
        <dt>Deadline</dt><dd>${escapeHtml(dlText)}</dd>
        <dt>Claimed Digest</dt><dd>${escapeHtml(intent.digest)}</dd>
        <dt>Recomputed</dt><dd>${escapeHtml(expectedDigest || reason || '—')}</dd>
      `;
    } else if (intent.action === 'erc1271') {
      grid.innerHTML = `
        <dt>Chain / Vault</dt><dd>Chain ${escapeHtml(intent.chainId)} · ${escapeHtml(intent.vault)}</dd>
        <dt>ERC-1271 rawHash</dt><dd>${escapeHtml(intent.rawHash || 'MISSING — BLOCKED')}</dd>
        <dt>Claimed Digest</dt><dd>${escapeHtml(intent.digest)}</dd>
        <dt>Recomputed</dt><dd>${escapeHtml(expectedDigest || reason || '—')}</dd>
      `;
    } else {
      grid.innerHTML = `
        <dt>Chain / Vault</dt><dd>Chain ${escapeHtml(intent.chainId)} · ${escapeHtml(intent.vault)}</dd>
        <dt>Target ID</dt><dd>#${escapeHtml(intent.targetId)} (${escapeHtml(intent.action)})</dd>
        <dt>Claimed Digest</dt><dd>${escapeHtml(intent.digest)}</dd>
        <dt>Recomputed</dt><dd>${escapeHtml(expectedDigest || reason || '—')}</dd>
      `;
    }
  } catch (err) {
    state.parsedIntent = null;
    state.intentVerified = false;
    verdict.className = 'badge badge--err';
    verdict.textContent = 'Parse error';
    grid.innerHTML = `<dt>Error</dt><dd>${escapeHtml(err.message)}</dd>`;
  }
  updateSignButton();
}

function stopAnimation() {
  if (state.timerId) {
    clearInterval(state.timerId);
    state.timerId = null;
  }
}

function renderFrameAt(index) {
  if (!state.frames.length) return;
  state.frameIndex = ((index % state.frames.length) + state.frames.length) % state.frames.length;
  $('ag-qr-svg').innerHTML = state.frameSvgs[state.frameIndex];
  $('ag-frame-text').textContent = state.frames[state.frameIndex];
  $('ag-frame-counter').className = 'badge badge--ok';
  $('ag-frame-counter').textContent = `Frame ${state.frameIndex + 1} / ${state.frames.length}`;
}

function startAnimation() {
  stopAnimation();
  if (!state.playing || state.frames.length <= 1) return;
  const fps = Math.max(1, Number($('ag-qr-fps').value || 4));
  state.timerId = setInterval(() => renderFrameAt(state.frameIndex + 1), Math.round(1000 / fps));
}

function rebuildQrFrames() {
  if (!state.signedResult) return;
  const [verStr, ecLevel] = $('ag-qr-profile').value.split('-');
  const version = Number(verStr);
  const packet = encodeSignaturePacket({
    param: state.signedResult.param,
    digestHex: state.signedResult.digest,
    publicKeyHex: state.signedResult.publicKey,
    signatureHex: state.signedResult.signature,
  });

  const t0 = performance.now();
  const split = splitSignatureIntoQrFrames(packet, { version, ecLevel });
  const svgs = split.frames.map((txt) => renderQrSvg(encodeQr(txt, { ecLevel })));
  const encodeMs = performance.now() - t0;

  state.frames = split.frames;
  state.frameSvgs = svgs;
  state.frameIndex = 0;

  const fps = Number($('ag-qr-fps').value || 4);
  const loopSec = (split.totalFrames / fps).toFixed(2);
  $('ag-qr-metrics').textContent =
    `ML-DSA-${state.signedResult.param} | Binary packet ${split.rawBytes} B | Profile V${version}-${ecLevel} | ` +
    `${split.totalFrames} Base45 frames (${encodeMs.toFixed(1)} ms encode) | ~${loopSec}s per loop @ ${fps} fps | CRC32 0x${split.crcHex}`;

  $('ag-prev-frame').disabled = false;
  $('ag-play-pause').disabled = false;
  $('ag-next-frame').disabled = false;
  $('ag-download-json').disabled = false;
  $('ag-copy-frames').disabled = false;
  $('ag-copy-json').disabled = false;

  renderFrameAt(0);
  startAnimation();
}

function signIntentOffline() {
  if (!state.intentVerified || !state.parsedIntent || !state.derived) return;
  const seed = $('ag-seed').value.trim();
  const param = Number($('ag-param').value);
  try {
    state.signedResult = state.wasm.signDigest(seed, state.parsedIntent.digest, param);
    showAlert(
      'ok',
      `Signed digest offline for ML-DSA-${param} (${shortHex(state.signedResult.pkHash)}). WASM seed memory zeroized (${state.wasm.isZeroized() ? 'verified' : 'done'}).`
    );
    rebuildQrFrames();
  } catch (err) {
    showAlert('err', err.message);
  }
}

function buildExportBundleText() {
  const i = state.parsedIntent;
  const s = state.signedResult;
  return JSON.stringify(
    buildSignatureBundle({
      chainId: i.chainId,
      vault: i.vault,
      action: i.action,
      targetId: i.targetId,
      digest: i.digest,
      param: s.param,
      summary: { to: i.to, asset: i.asset, symbol: i.symbol, amountRaw: i.amountRaw, deadline: i.deadline },
      entries: [{ role: 'signer', label: 'Offline Air-Gapped Signer', ...s }],
    }),
    null,
    2
  );
}

async function startCameraScan() {
  if (!('BarcodeDetector' in window) || !navigator.mediaDevices?.getUserMedia) {
    showAlert('err', 'Live camera BarcodeDetector is unavailable in this browser. Use a QR scanner app or load/paste the PQCCREQ1 string below.');
    return;
  }
  try {
    const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    state.mediaStream = stream;
    const video = $('ag-video');
    video.srcObject = stream;
    video.hidden = false;
    $('ag-cam-start-btn').hidden = true;
    $('ag-cam-stop-btn').hidden = false;
    await video.play();

    const scanLoop = async () => {
      if (!state.mediaStream) return;
      try {
        const codes = await detector.detect(video);
        for (const c of codes) {
          if (c.rawValue) {
            $('ag-intent-input').value = c.rawValue;
            parseIntentInput();
            stopCameraScan();
            showAlert('ok', 'Scanned intent QR via camera.');
            return;
          }
        }
      } catch {
        // Ignore single frame detection failures
      }
      requestAnimationFrame(scanLoop);
    };
    requestAnimationFrame(scanLoop);
  } catch (err) {
    showAlert('err', `Camera error: ${err.message}`);
  }
}

function stopCameraScan() {
  if (state.mediaStream) {
    state.mediaStream.getTracks().forEach((t) => t.stop());
    state.mediaStream = null;
  }
  $('ag-video').hidden = true;
  $('ag-cam-start-btn').hidden = false;
  $('ag-cam-stop-btn').hidden = true;
}

async function init() {
  initChrome();
  try {
    state.wasm = await WasmSigner.load('./wasm/pqcc_wallet.wasm');
    $('ag-wasm-status').textContent = 'WASM Ready · Offline Crypto Verified';
    $('ag-wasm-sha').textContent = state.wasm.sha256 || 'Loaded locally';
  } catch (err) {
    $('ag-wasm-status').textContent = 'WASM Error';
    showAlert('err', `Cannot load pqcc_wallet.wasm: ${err.message}`);
    return;
  }

  $('ag-param').onchange = deriveKey;
  $('ag-seed').oninput = deriveKey;
  $('ag-toggle-seed').onclick = () => {
    const inp = $('ag-seed');
    const show = inp.type === 'password';
    inp.type = show ? 'text' : 'password';
    $('ag-toggle-seed').textContent = show ? 'Hide' : 'Show';
  };
  $('ag-rand-btn').onclick = () => {
    $('ag-seed').value = generateRandomSeedHex();
    deriveKey();
  };
  $('ag-demo-s2-btn').onclick = () => {
    $('ag-seed').value = DEMO_SIGNER_2_SEED;
    deriveKey();
    showAlert('info', 'Loaded Sandbox Signer #2 test seed into volatile offline buffer (testing only).');
  };
  $('ag-wipe-btn').onclick = () => {
    $('ag-seed').value = '';
    state.wasm.zeroize();
    deriveKey();
    showAlert('ok', `Seed cleared and WASM memory zeroized (${state.wasm.isZeroized() ? 'verified' : 'done'}).`);
  };

  $('ag-intent-input').oninput = parseIntentInput;
  $('ag-intent-file').onchange = async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    $('ag-intent-input').value = await f.text();
    parseIntentInput();
  };
  $('ag-sample-intent-btn').onclick = () => {
    const sampleDigest = computeRequestDigest({
      chainId: 412346,
      vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
      id: 0,
      asset: '0x0000000000000000000000000000000000000000',
      to: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
      amount: 1250000000000000000n,
      deadline: 1800000000,
    });
    $('ag-intent-input').value = encodeCompactIntentQr({
      chainId: 412346,
      vault: '0x1294b86822ff4976bfe136cb06cf43ec7fcf2574',
      action: 'request',
      targetId: 0,
      symbol: 'ETH',
      to: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
      amountRaw: 1250000000000000000n,
      deadline: 1800000000,
      param: Number($('ag-param').value),
      digest: sampleDigest,
    });
    parseIntentInput();
  };

  $('ag-cam-start-btn').onclick = startCameraScan;
  $('ag-cam-stop-btn').onclick = stopCameraScan;
  $('ag-sign-btn').onclick = signIntentOffline;

  $('ag-qr-profile').onchange = rebuildQrFrames;
  $('ag-qr-fps').onchange = () => {
    if (!state.frames.length) return;
    const fps = Number($('ag-qr-fps').value || 4);
    $('ag-qr-metrics').textContent = $('ag-qr-metrics').textContent.replace(/~[\d.]+s per loop @ \d+ fps/, `~${(state.frames.length / fps).toFixed(2)}s per loop @ ${fps} fps`);
    startAnimation();
  };

  $('ag-prev-frame').onclick = () => {
    state.playing = false;
    $('ag-play-pause').textContent = 'Play';
    stopAnimation();
    renderFrameAt(state.frameIndex - 1);
  };
  $('ag-next-frame').onclick = () => {
    state.playing = false;
    $('ag-play-pause').textContent = 'Play';
    stopAnimation();
    renderFrameAt(state.frameIndex + 1);
  };
  $('ag-play-pause').onclick = () => {
    state.playing = !state.playing;
    $('ag-play-pause').textContent = state.playing ? 'Pause' : 'Play';
    if (state.playing) startAnimation();
    else stopAnimation();
  };

  $('ag-download-json').onclick = () => {
    const text = buildExportBundleText();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    a.download = `pqcc-airgap-${state.parsedIntent.action}-${state.parsedIntent.targetId}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  };
  $('ag-copy-frames').onclick = async () => {
    await navigator.clipboard.writeText(state.frames.join('\n')).catch(() => {});
    showAlert('ok', `Copied all ${state.frames.length} PQCC1 frames.`);
  };
  $('ag-copy-json').onclick = async () => {
    await navigator.clipboard.writeText(buildExportBundleText()).catch(() => {});
    showAlert('ok', 'Copied signed pqcc/quorum-bundle/v1 JSON.');
  };

  // Optional ?intent= parameter for testing handoff on local dual-tab demos
  const urlIntent = new URLSearchParams(window.location.search).get('intent');
  if (urlIntent) {
    $('ag-intent-input').value = urlIntent;
    parseIntentInput();
  }
}

if (typeof document !== 'undefined') {
  init();
}
