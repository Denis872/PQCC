// Pure ES module Ethereum primitives for PQCC: Keccak-256, EIP-55 checksums,
// fixed/dynamic Solidity ABI codec, unit math, and PqVault digest builders.
// Zero external dependencies so site/ works without a build step.

const MASK64 = (1n << 64n) - 1n;

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

function rotl64(x, n) {
  if (n === 0) return x;
  return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
}

function keccakF1600(state) {
  const bc = new Array(5);
  for (let round = 0; round < 24; round++) {
    for (let i = 0; i < 5; i++) {
      bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) {
        state[j + i] = (state[j + i] ^ t) & MASK64;
      }
    }
    let t = state[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      bc[0] = state[j];
      state[j] = rotl64(t, KECCAK_ROTC[i]);
      t = bc[0];
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = state[j + i];
      for (let i = 0; i < 5; i++) {
        state[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
    }
    state[0] = (state[0] ^ KECCAK_RC[round]) & MASK64;
  }
}

export function utf8ToBytes(text) {
  return new TextEncoder().encode(String(text));
}

export function normalizeHex(hex) {
  const s = String(hex ?? '').trim().toLowerCase();
  return s.startsWith('0x') ? s.slice(2) : s;
}

export function isHex(value, exactBytes = null) {
  const clean = normalizeHex(value);
  if (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0) return false;
  if (exactBytes !== null) return clean.length === exactBytes * 2;
  return true;
}

export function hexToBytes(hex) {
  const clean = normalizeHex(hex);
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes, prefix = true) {
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return prefix ? `0x${hex}` : hex;
}

export function keccak256Bytes(input) {
  const bytes = input instanceof Uint8Array
    ? input
    : typeof input === 'string' && input.startsWith('0x')
      ? hexToBytes(input)
      : utf8ToBytes(input);

  const rate = 136; // (1600 - 512) / 8
  const paddedLen = Math.ceil((bytes.length + 1) / rate) * rate;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] ^= 0x01; // Ethereum Keccak-256 domain padding
  padded[paddedLen - 1] ^= 0x80;

  const state = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < 17; i++) {
      let lane = 0n;
      const base = off + i * 8;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(padded[base + b]) << BigInt(b * 8);
      }
      state[i] ^= lane;
    }
    keccakF1600(state);
  }

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let lane = state[i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((lane >> BigInt(b * 8)) & 0xffn);
    }
  }
  return out;
}

export function keccak256Hex(input) {
  return bytesToHex(keccak256Bytes(input));
}

export function fnSelector(signature) {
  return keccak256Hex(utf8ToBytes(signature)).slice(0, 10);
}

export function isAddress(addr) {
  return isHex(addr, 20);
}

export function normalizeAddress(addr) {
  if (!isAddress(addr)) throw new Error(`Invalid Ethereum address: ${addr}`);
  return `0x${normalizeHex(addr)}`;
}

export function toChecksumAddress(addr) {
  const lower = normalizeHex(addr);
  if (lower.length !== 40) throw new Error(`Invalid Ethereum address: ${addr}`);
  const hashHex = bytesToHex(keccak256Bytes(utf8ToBytes(lower)), false);
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    const ch = lower[i];
    out += parseInt(hashHex[i], 16) >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

export function shortHex(hex, left = 6, right = 4) {
  const s = String(hex || '');
  if (s.length <= left + right + 2) return s;
  return `${s.slice(0, left + (s.startsWith('0x') ? 2 : 0))}…${s.slice(-right)}`;
}

export function parseUnits(value, decimals = 18) {
  const raw = String(value ?? '').trim();
  if (!/^\d+(\.\d+)?$/.test(raw)) {
    throw new Error('Amount must be a non-negative decimal number');
  }
  const [whole, frac = ''] = raw.split('.');
  if (frac.length > decimals) {
    throw new Error(`Too many decimal places (max ${decimals})`);
  }
  const paddedFrac = frac.padEnd(decimals, '0');
  return BigInt(whole) * (10n ** BigInt(decimals)) + BigInt(paddedFrac || '0');
}

export function formatUnits(amount, decimals = 18, precision = 6) {
  const value = BigInt(amount);
  const neg = value < 0n;
  const abs = neg ? -value : value;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const frac = (abs % base).toString().padStart(decimals, '0');
  const clipped = frac.slice(0, precision).replace(/0+$/, '');
  const prefix = neg ? '-' : '';
  return clipped ? `${prefix}${whole}.${clipped}` : `${prefix}${whole}`;
}

// ---------- ABI Encoding ----------

function padWordRight(hexNoPrefix) {
  const clean = normalizeHex(hexNoPrefix);
  const padBytes = Math.ceil(clean.length / 64) * 64 - clean.length;
  return clean + '0'.repeat(padBytes);
}

function encodeUint256Word(v, bits = 256) {
  const n = BigInt(v);
  const max = 1n << BigInt(bits);
  if (n < 0n || n >= max) throw new Error(`uint${bits} out of range`);
  return n.toString(16).padStart(64, '0');
}

function encodeAddressWord(addr) {
  return normalizeHex(normalizeAddress(addr)).padStart(64, '0');
}

function encodeBytes32Word(b32) {
  if (!isHex(b32, 32)) throw new Error(`Expected bytes32, got ${b32}`);
  return normalizeHex(b32).padStart(64, '0');
}

function encodeBoolWord(flag) {
  return (flag ? 1n : 0n).toString(16).padStart(64, '0');
}

function encodeDynamicBytes(hexOrBytes) {
  const clean = hexOrBytes instanceof Uint8Array
    ? bytesToHex(hexOrBytes, false)
    : normalizeHex(hexOrBytes);
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('Invalid dynamic bytes');
  }
  const byteLen = clean.length / 2;
  return encodeUint256Word(byteLen) + padWordRight(clean);
}

function encodeDynamicBytesArray(items) {
  const parts = items.map((item) => encodeDynamicBytes(item));
  let head = '';
  let tail = '';
  let offset = parts.length * 32;
  for (const part of parts) {
    head += encodeUint256Word(offset);
    tail += part;
    offset += part.length / 2;
  }
  return encodeUint256Word(parts.length) + head + tail;
}

function encodeStaticArray(items, encodeWordFn) {
  return encodeUint256Word(items.length) + items.map((item) => encodeWordFn(item)).join('');
}

function isDynamicType(type) {
  if (type === 'bytes' || type === 'string') return true;
  if (type.endsWith('[]')) return true;
  if (type.startsWith('(') && type.endsWith(')')) {
    return splitTupleTypes(type.slice(1, -1)).some(isDynamicType);
  }
  return false;
}

export function splitTupleTypes(str) {
  const types = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
    else if (ch === ',' && depth === 0) {
      types.push(str.slice(start, i).trim());
      start = i + 1;
    }
  }
  const last = str.slice(start).trim();
  if (last) types.push(last);
  return types;
}

export function abiEncode(types, values) {
  if (types.length !== values.length) {
    throw new Error(`ABI encode length mismatch: ${types.length} vs ${values.length}`);
  }
  const heads = new Array(types.length);
  const tails = [];
  let tailOffset = types.length * 32;

  for (let i = 0; i < types.length; i++) {
    const type = types[i].trim();
    const val = values[i];
    if (!isDynamicType(type)) {
      if (type === 'address') heads[i] = encodeAddressWord(val);
      else if (type === 'bytes32') heads[i] = encodeBytes32Word(val);
      else if (type === 'bool') heads[i] = encodeBoolWord(Boolean(val));
      else if (type.startsWith('uint')) {
        const bits = Number(type.slice(4) || '256');
        if (!Number.isInteger(bits) || bits < 8 || bits > 256 || bits % 8 !== 0) {
          throw new Error(`Unsupported uint ABI type: ${type}`);
        }
        heads[i] = encodeUint256Word(val, bits);
      }
      else if (type.startsWith('(')) {
        const inner = splitTupleTypes(type.slice(1, -1));
        heads[i] = normalizeHex(abiEncode(inner, val));
      } else {
        throw new Error(`Unsupported static ABI type: ${type}`);
      }
    } else {
      heads[i] = encodeUint256Word(tailOffset);
      let encoded = '';
      if (type === 'bytes') encoded = encodeDynamicBytes(val);
      else if (type === 'string') encoded = encodeDynamicBytes(utf8ToBytes(val));
      else if (type === 'bytes32[]') encoded = encodeStaticArray(val, encodeBytes32Word);
      else if (type === 'address[]') encoded = encodeStaticArray(val, encodeAddressWord);
      else if (type === 'uint256[]') encoded = encodeStaticArray(val, encodeUint256Word);
      else if (type === 'bytes[]') encoded = encodeDynamicBytesArray(val);
      else if (type.startsWith('(')) {
        const inner = splitTupleTypes(type.slice(1, -1));
        encoded = normalizeHex(abiEncode(inner, val));
      } else {
        throw new Error(`Unsupported dynamic ABI type: ${type}`);
      }
      tails.push(encoded);
      tailOffset += encoded.length / 2;
    }
  }
  return `0x${heads.join('')}${tails.join('')}`;
}

export function encodeCall(signature, types, values) {
  return fnSelector(signature) + normalizeHex(abiEncode(types, values));
}

// ---------- ABI Decoding ----------

function readWordBigInt(hexNoPrefix, byteOffset) {
  const start = byteOffset * 2;
  const wordHex = hexNoPrefix.slice(start, start + 64);
  if (wordHex.length !== 64) throw new Error('ABI decode out of bounds');
  return BigInt(`0x${wordHex}`);
}

export function decodeWordAddress(hexNoPrefix, byteOffset) {
  const start = byteOffset * 2 + 24;
  return toChecksumAddress(`0x${hexNoPrefix.slice(start, start + 40)}`);
}

export function decodeWordBytes32(hexNoPrefix, byteOffset) {
  const start = byteOffset * 2;
  return `0x${hexNoPrefix.slice(start, start + 64)}`;
}

export function decodeWordBool(hexNoPrefix, byteOffset) {
  return readWordBigInt(hexNoPrefix, byteOffset) !== 0n;
}

export function decodeWordUint(hexNoPrefix, byteOffset) {
  return readWordBigInt(hexNoPrefix, byteOffset);
}

export function decodeDynamicBytes(hexNoPrefix, headOffset) {
  const offset = Number(readWordBigInt(hexNoPrefix, headOffset));
  const len = Number(readWordBigInt(hexNoPrefix, offset));
  const start = (offset + 32) * 2;
  return `0x${hexNoPrefix.slice(start, start + len * 2)}`;
}

export function decodeString(hex) {
  const clean = normalizeHex(hex);
  if (!clean) return '';
  const dataHex = decodeDynamicBytes(clean, 0);
  return new TextDecoder().decode(hexToBytes(dataHex));
}

export function decodeBytes32Array(hex) {
  const clean = normalizeHex(hex);
  const offset = Number(readWordBigInt(clean, 0));
  const len = Number(readWordBigInt(clean, offset));
  const items = [];
  for (let i = 0; i < len; i++) {
    items.push(decodeWordBytes32(clean, offset + 32 + i * 32));
  }
  return items;
}

export function decodeGetRequest(hex) {
  // PqVault.Request memory: (address asset, uint64 monthlyStart, address to, uint256 amount,
  // uint256 nonce, uint64 deadline, uint64 executeAfter, uint64 dailyStart, bool executed, bool cancelled)
  // Contract returns Request wrapped as single tuple? In Solidity external return of static struct has no head offset!
  const clean = normalizeHex(hex);
  if (clean.length < 10 * 64) throw new Error('Truncated getRequest response');
  return {
    asset: decodeWordAddress(clean, 0),
    monthlyStart: Number(decodeWordUint(clean, 32)),
    to: decodeWordAddress(clean, 64),
    amount: decodeWordUint(clean, 96),
    nonce: decodeWordUint(clean, 128),
    deadline: Number(decodeWordUint(clean, 160)),
    executeAfter: Number(decodeWordUint(clean, 192)),
    dailyStart: Number(decodeWordUint(clean, 224)),
    executed: decodeWordBool(clean, 256),
    cancelled: decodeWordBool(clean, 288),
  };
}

export function decodeGetRecovery(hex) {
  const clean = normalizeHex(hex);
  if (clean.length < 5 * 64) throw new Error('Truncated getRecovery response');
  return {
    newSignersHash: decodeWordBytes32(clean, 0),
    newThreshold: Number(decodeWordUint(clean, 32)),
    executeAfter: Number(decodeWordUint(clean, 64)),
    executed: decodeWordBool(clean, 96),
    cancelled: decodeWordBool(clean, 128),
  };
}

export function decodePolicyLimits(hex) {
  const clean = normalizeHex(hex);
  if (clean.length < 3 * 64) throw new Error('Truncated limitsOf response');
  return {
    txLimit: decodeWordUint(clean, 0),
    dailyLimit: decodeWordUint(clean, 32),
    monthlyLimit: decodeWordUint(clean, 64),
  };
}

export function decodePolicySpent(hex) {
  const clean = normalizeHex(hex);
  if (clean.length < 4 * 64) throw new Error('Truncated spent response');
  return {
    daily: { start: Number(decodeWordUint(clean, 0)), spent: decodeWordUint(clean, 32) },
    monthly: { start: Number(decodeWordUint(clean, 64)), spent: decodeWordUint(clean, 96) },
  };
}

export function decodePolicyRemaining(hex) {
  const clean = normalizeHex(hex);
  if (clean.length < 2 * 64) throw new Error('Truncated remaining response');
  return {
    daily: decodeWordUint(clean, 0),
    monthly: decodeWordUint(clean, 32),
  };
}

// ---------- PqVault Domain Digests (exact match to PqVault.sol) ----------

export const DOMAIN_REQUEST = keccak256Hex(utf8ToBytes('PQCC/v1/request'));
export const DOMAIN_WITHDRAW = keccak256Hex(utf8ToBytes('PQCC/v1/vault'));
export const DOMAIN_CANCEL = keccak256Hex(utf8ToBytes('PQCC/v1/cancel'));
export const DOMAIN_RECOVERY = keccak256Hex(utf8ToBytes('PQCC/v1/recovery'));
export const DOMAIN_RECOVERY_VETO = keccak256Hex(utf8ToBytes('PQCC/v1/recovery-veto'));
export const DOMAIN_ROTATE = keccak256Hex(utf8ToBytes('PQCC/v1/rotate'));
export const DOMAIN_ERC1271 = keccak256Hex(utf8ToBytes('PQCC/v1/erc1271'));

export function computeRequestDigest({ chainId, vault, id, asset, to, amount, deadline }) {
  return keccak256Hex(
    abiEncode(
      ['bytes32', 'uint256', 'address', 'uint256', 'address', 'address', 'uint256', 'uint64'],
      [DOMAIN_REQUEST, BigInt(chainId), vault, BigInt(id), asset, to, BigInt(amount), BigInt(deadline)]
    )
  );
}

export function computeWithdrawDigest({ chainId, vault, asset, to, amount, nonce, deadline }) {
  return keccak256Hex(
    abiEncode(
      ['bytes32', 'uint256', 'address', 'address', 'address', 'uint256', 'uint256', 'uint64'],
      [DOMAIN_WITHDRAW, BigInt(chainId), vault, asset, to, BigInt(amount), BigInt(nonce), BigInt(deadline)]
    )
  );
}

export function computeCancelDigest({ chainId, vault, id }) {
  return keccak256Hex(
    abiEncode(['bytes32', 'uint256', 'address', 'uint256'], [DOMAIN_CANCEL, BigInt(chainId), vault, BigInt(id)])
  );
}

export function computeNewSignersHash(newSigners) {
  return keccak256Hex(abiEncode(['bytes32[]'], [newSigners]));
}

export function computeRecoveryDigest({ chainId, vault, id, newSigners, newThreshold }) {
  const newSignersHash = computeNewSignersHash(newSigners);
  return keccak256Hex(
    abiEncode(
      ['bytes32', 'uint256', 'address', 'uint256', 'bytes32', 'uint8'],
      [DOMAIN_RECOVERY, BigInt(chainId), vault, BigInt(id), newSignersHash, Number(newThreshold)]
    )
  );
}

export function computeRecoveryVetoDigest({ chainId, vault, id }) {
  return keccak256Hex(
    abiEncode(
      ['bytes32', 'uint256', 'address', 'uint256'],
      [DOMAIN_RECOVERY_VETO, BigInt(chainId), vault, BigInt(id)]
    )
  );
}

export function computeRotateDigest({ chainId, vault, nonce, newSigners, newThreshold }) {
  const newSignersHash = computeNewSignersHash(newSigners);
  return keccak256Hex(
    abiEncode(
      ['bytes32', 'uint256', 'address', 'uint256', 'bytes32', 'uint8'],
      [DOMAIN_ROTATE, BigInt(chainId), vault, BigInt(nonce), newSignersHash, Number(newThreshold)]
    )
  );
}

export function computeErc1271Digest({ chainId, vault, hash }) {
  return keccak256Hex(
    abiEncode(['bytes32', 'uint256', 'address', 'bytes32'], [DOMAIN_ERC1271, BigInt(chainId), vault, hash])
  );
}

export function encodeErc1271Quorum(publicKeys, signatures) {
  return abiEncode(['bytes[]', 'bytes[]'], [publicKeys, signatures]);
}

// ---------- Custom Error Decoding ----------

const KNOWN_ERRORS = [
  'NotAsset()',
  'ZeroAmount()',
  'InsufficientBalance()',
  'DeadlinePassed()',
  'NotYetExecutable()',
  'AlreadyClosed()',
  'InvalidId()',
  'InvalidRecipient()',
  'NotExpired()',
  'LengthMismatch()',
  'QuorumNotMet()',
  'NotSigner()',
  'DuplicateKey()',
  'BadSignature()',
  'TransferFailed()',
  'Reentrant()',
  'InvalidConfig()',
  'InvalidSignerSet()',
  'RecoveryClosed()',
  'RecoveryNotYetExecutable()',
  'RecoveryHashMismatch()',
  'UnknownAsset()',
  'NotVault()',
  'FeeRateTooHigh()',
  'ZeroAddress()',
  'UnknownParameterSet()',
  'DeploymentFailed()',
  'InvalidVerifier()',
  'InvalidFeeRate()',
];

const LIMIT_KINDS = ['Transaction', 'Daily', 'Monthly'];
const LIMIT_EXCEEDED_SELECTOR = fnSelector('LimitExceeded(uint8)').toLowerCase();

const ERROR_SELECTORS = Object.fromEntries(
  KNOWN_ERRORS.map((sig) => [fnSelector(sig).toLowerCase(), sig.replace(/\(\)$/, '')])
);

export function decodeRevertData(data) {
  const hex = typeof data === 'string' ? data.toLowerCase() : '';
  if (!hex || !hex.startsWith('0x') || hex.length < 10) return null;
  const sel = hex.slice(0, 10);
  if (sel === LIMIT_EXCEEDED_SELECTOR && hex.length >= 74) {
    const kindIdx = Number(BigInt(`0x${hex.slice(10, 74)}`));
    const kindLabel = LIMIT_KINDS[kindIdx] || `Kind#${kindIdx}`;
    return `LimitExceeded(${kindLabel}) (${sel})`;
  }
  if (ERROR_SELECTORS[sel]) {
    return `${ERROR_SELECTORS[sel]} (${sel})`;
  }
  if (sel === '0x08c379a0' && hex.length >= 138) {
    try {
      return decodeString(`0x${hex.slice(10)}`);
    } catch {
      return 'Reverted with Error(string)';
    }
  }
  return `Reverted with selector ${sel}`;
}
