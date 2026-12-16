// Pure-JS ISO/IEC 18004 QR Code encoder + Base45 (RFC 9285) + PQCC Air-Gapped QR Framing (pqcc/qr/v1).
// Zero external dependencies; works 100% offline.

import { bytesToHex, hexToBytes, isAddress, isHex, toChecksumAddress } from './eth.js';

export const QR_EC_LEVELS = { L: 1, M: 0, Q: 3, H: 2 };
const FORMAT_EC_BITS = { L: 1, M: 0, Q: 3, H: 2 }; // 01=L, 00=M, 11=Q, 10=H

export const BASE45_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
const BASE45_MAP = new Map([...BASE45_ALPHABET].map((ch, idx) => [ch, idx]));

// ISO 18004 Alignment Pattern coordinates for Versions 1..40
const ALIGNMENT_PATTERNS = [
  [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42],
  [6, 26, 46], [6, 28, 50], [6, 30, 54], [6, 32, 58], [6, 34, 62], [6, 26, 46, 66],
  [6, 26, 48, 70], [6, 26, 50, 74], [6, 30, 54, 78], [6, 30, 56, 82], [6, 30, 58, 86],
  [6, 34, 62, 90], [6, 28, 50, 72, 94], [6, 26, 50, 74, 98], [6, 30, 54, 78, 102],
  [6, 28, 54, 80, 106], [6, 32, 58, 84, 110], [6, 30, 58, 86, 114], [6, 34, 62, 90, 118],
  [6, 26, 50, 74, 98, 122], [6, 30, 54, 78, 102, 126], [6, 26, 52, 78, 104, 130],
  [6, 30, 56, 82, 108, 134], [6, 34, 60, 86, 112, 138], [6, 30, 58, 86, 114, 142],
  [6, 34, 62, 90, 118, 146], [6, 30, 54, 78, 102, 126, 150], [6, 24, 50, 76, 102, 128, 154],
  [6, 28, 54, 80, 106, 132, 158], [6, 32, 58, 84, 110, 136, 162], [6, 26, 54, 82, 110, 138, 166],
  [6, 30, 58, 86, 114, 142, 170],
];

// Exact ISO 18004 RS block counts: [count, totalCount, dataCount, ...] for V1..V40
const RS_TABLE = {
  L: [
    [1, 26, 19], [1, 44, 34], [1, 70, 55], [1, 100, 80], [1, 134, 108],
    [2, 86, 68], [2, 98, 78], [2, 121, 97], [2, 146, 116], [2, 86, 68, 2, 87, 69],
    [4, 101, 81], [2, 116, 92, 2, 117, 93], [4, 133, 107], [3, 145, 115, 1, 146, 116],
    [5, 109, 87, 1, 110, 88], [5, 122, 98, 1, 123, 99], [1, 135, 107, 5, 136, 108],
    [5, 150, 120, 1, 151, 121], [3, 141, 113, 4, 142, 114], [3, 135, 107, 5, 136, 108],
    [4, 144, 116, 4, 145, 117], [2, 139, 111, 7, 140, 112], [4, 151, 121, 5, 152, 122],
    [6, 147, 117, 4, 148, 118], [8, 132, 106, 4, 133, 107], [10, 142, 114, 2, 143, 115],
    [8, 152, 122, 4, 153, 123], [3, 147, 117, 10, 148, 118], [7, 146, 116, 7, 147, 117],
    [5, 145, 115, 10, 146, 116], [13, 145, 115, 3, 146, 116], [17, 145, 115],
    [17, 145, 115, 1, 146, 116], [13, 145, 115, 6, 146, 116], [12, 151, 121, 7, 152, 122],
    [6, 151, 121, 14, 152, 122], [17, 152, 122, 4, 153, 123], [4, 152, 122, 18, 153, 123],
    [20, 147, 117, 4, 148, 118], [19, 148, 118, 6, 149, 119],
  ],
  M: [
    [1, 26, 16], [1, 44, 28], [1, 70, 44], [2, 50, 32], [2, 67, 43],
    [4, 43, 27], [4, 49, 31], [2, 60, 38, 2, 61, 39], [3, 58, 36, 2, 59, 37],
    [4, 69, 43, 1, 70, 44], [1, 80, 50, 4, 81, 51], [6, 58, 36, 2, 59, 37],
    [8, 59, 37, 1, 60, 38], [4, 64, 40, 5, 65, 41], [5, 65, 41, 5, 66, 42],
    [7, 73, 45, 3, 74, 46], [10, 74, 46, 1, 75, 47], [9, 69, 43, 4, 70, 44],
    [3, 70, 44, 11, 71, 45], [3, 67, 41, 13, 68, 42], [17, 68, 42], [17, 74, 46],
    [4, 75, 47, 14, 76, 48], [6, 73, 45, 14, 74, 46], [8, 75, 47, 13, 76, 48],
    [19, 74, 46, 4, 75, 47], [22, 73, 45, 3, 74, 46], [3, 73, 45, 23, 74, 46],
    [21, 73, 45, 7, 74, 46], [19, 75, 47, 10, 76, 48], [2, 74, 46, 29, 75, 47],
    [10, 74, 46, 23, 75, 47], [14, 74, 46, 21, 75, 47], [14, 74, 46, 23, 75, 47],
    [12, 75, 47, 26, 76, 48], [6, 75, 47, 34, 76, 48], [29, 74, 46, 14, 75, 47],
    [13, 74, 46, 32, 75, 47], [40, 75, 47, 7, 76, 48], [18, 75, 47, 31, 76, 48],
  ],
  Q: [
    [1, 26, 13], [1, 44, 22], [2, 35, 17], [2, 50, 24], [2, 33, 15, 2, 34, 16],
    [4, 43, 19], [2, 32, 14, 4, 33, 15], [4, 40, 18, 2, 41, 19], [4, 36, 16, 4, 37, 17],
    [6, 43, 19, 2, 44, 20], [4, 50, 22, 4, 51, 23], [4, 46, 20, 6, 47, 21],
    [8, 44, 20, 4, 45, 21], [11, 36, 16, 5, 37, 17], [5, 54, 24, 7, 55, 25],
    [15, 43, 19, 2, 44, 20], [1, 50, 22, 15, 51, 23], [17, 50, 22, 1, 51, 23],
    [17, 47, 21, 4, 48, 22], [15, 54, 24, 5, 55, 25], [17, 50, 22, 6, 51, 23],
    [7, 54, 24, 16, 55, 25], [11, 54, 24, 14, 55, 25], [11, 54, 24, 16, 55, 25],
    [7, 54, 24, 22, 55, 25], [28, 50, 22, 6, 51, 23], [8, 53, 23, 26, 54, 24],
    [4, 54, 24, 31, 55, 25], [1, 53, 23, 37, 54, 24], [15, 54, 24, 25, 55, 25],
    [42, 54, 24, 1, 55, 25], [10, 54, 24, 35, 55, 25], [29, 54, 24, 19, 55, 25],
    [44, 54, 24, 7, 55, 25], [39, 54, 24, 14, 55, 25], [46, 54, 24, 10, 55, 25],
    [49, 54, 24, 10, 55, 25], [48, 54, 24, 14, 55, 25], [43, 54, 24, 22, 55, 25],
    [34, 54, 24, 34, 55, 25],
  ],
  H: [
    [1, 26, 9], [1, 44, 16], [2, 35, 13], [4, 25, 9], [2, 33, 11, 2, 34, 12],
    [4, 43, 15], [4, 39, 13, 1, 40, 14], [4, 40, 14, 2, 41, 15], [4, 36, 12, 4, 37, 13],
    [6, 43, 15, 2, 44, 16], [3, 36, 12, 8, 37, 13], [7, 42, 14, 4, 43, 15],
    [12, 33, 11, 4, 34, 12], [11, 36, 12, 5, 37, 13], [11, 36, 12, 7, 37, 13],
    [3, 45, 15, 13, 46, 16], [2, 42, 14, 17, 43, 15], [2, 42, 14, 19, 43, 15],
    [9, 39, 13, 16, 40, 14], [15, 43, 15, 10, 44, 16], [19, 46, 16, 6, 47, 17],
    [34, 37, 13], [16, 45, 15, 14, 46, 16], [30, 46, 16, 2, 47, 17],
    [22, 45, 15, 13, 46, 16], [33, 46, 16, 4, 47, 17], [12, 45, 15, 28, 46, 16],
    [11, 45, 15, 31, 46, 16], [19, 45, 15, 26, 46, 16], [23, 45, 15, 25, 46, 16],
    [23, 45, 15, 28, 46, 16], [19, 45, 15, 35, 46, 16], [11, 45, 15, 46, 46, 16],
    [59, 46, 16, 1, 47, 17], [22, 45, 15, 41, 46, 16], [2, 45, 15, 64, 46, 16],
    [24, 45, 15, 46, 46, 16], [42, 45, 15, 32, 46, 16], [10, 45, 15, 67, 46, 16],
    [20, 45, 15, 61, 46, 16],
  ],
};

// GF(256) with primitive polynomial 0x11d (ISO 18004)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

const POLY_CACHE = new Map();
function rsGeneratorPoly(degree) {
  if (POLY_CACHE.has(degree)) return POLY_CACHE.get(degree);
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  POLY_CACHE.set(degree, poly);
  return poly;
}

function rsComputeEc(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const res = new Uint8Array(data.length + ecCount);
  res.set(data, 0);
  for (let i = 0; i < data.length; i++) {
    const factor = res[i];
    if (factor === 0) continue;
    for (let j = 0; j < gen.length; j++) {
      res[i + j] ^= gfMul(gen[j], factor);
    }
  }
  return res.slice(data.length);
}

function getRsBlocks(version, ecLevel) {
  const spec = RS_TABLE[ecLevel]?.[version - 1];
  if (!spec) throw new Error(`Unsupported QR version ${version} or level ${ecLevel}`);
  const blocks = [];
  for (let i = 0; i < spec.length; i += 3) {
    const count = spec[i];
    const total = spec[i + 1];
    const data = spec[i + 2];
    for (let k = 0; k < count; k++) blocks.push({ total, data });
  }
  return blocks;
}

function totalDataBytes(version, ecLevel) {
  return getRsBlocks(version, ecLevel).reduce((sum, b) => sum + b.data, 0);
}

function isAlphanumericText(text) {
  for (let i = 0; i < text.length; i++) {
    if (!BASE45_MAP.has(text[i])) return false;
  }
  return true;
}

function countIndicatorBits(version, isAlpha) {
  if (isAlpha) return version <= 9 ? 9 : version <= 26 ? 11 : 13;
  return version <= 9 ? 8 : 16;
}

function requiredDataBits(textOrBytes, isAlpha, version) {
  const len = typeof textOrBytes === 'string' && !isAlpha
    ? new TextEncoder().encode(textOrBytes).length
    : textOrBytes.length;
  const header = 4 + countIndicatorBits(version, isAlpha);
  if (isAlpha) {
    return header + Math.floor(len / 2) * 11 + (len % 2) * 6;
  }
  return header + len * 8;
}

export function capacityForVersion(version, ecLevel = 'L', alphanumeric = true) {
  const bytes = totalDataBytes(version, ecLevel);
  const totalBits = bytes * 8;
  const headerBits = 4 + countIndicatorBits(version, alphanumeric);
  const avail = totalBits - headerBits;
  if (avail <= 0) return 0;
  if (alphanumeric) {
    const pairs = Math.floor(avail / 11);
    const rem = avail % 11 >= 6 ? 1 : 0;
    return pairs * 2 + rem;
  }
  return Math.floor(avail / 8);
}

export function chooseMinVersion(text, ecLevel = 'L', minVersion = 1) {
  const isAlpha = typeof text === 'string' && isAlphanumericText(text);
  for (let v = minVersion; v <= 40; v++) {
    const bitsNeeded = requiredDataBits(text, isAlpha, v);
    if (bitsNeeded <= totalDataBytes(v, ecLevel) * 8) {
      return { version: v, isAlpha };
    }
  }
  throw new Error('Payload exceeds QR Version 40 capacity');
}

function encodeBitStream(input, isAlpha, version, targetDataBytes) {
  const bits = [];
  const pushBits = (value, count) => {
    for (let i = count - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };

  if (isAlpha) {
    pushBits(0b0010, 4);
    pushBits(input.length, countIndicatorBits(version, true));
    for (let i = 0; i < input.length; i += 2) {
      if (i + 1 < input.length) {
        const pair = BASE45_MAP.get(input[i]) * 45 + BASE45_MAP.get(input[i + 1]);
        pushBits(pair, 11);
      } else {
        pushBits(BASE45_MAP.get(input[i]), 6);
      }
    }
  } else {
    const bytes = input instanceof Uint8Array ? input : new TextEncoder().encode(input);
    pushBits(0b0100, 4);
    pushBits(bytes.length, countIndicatorBits(version, false));
    for (const b of bytes) pushBits(b, 8);
  }

  const maxBits = targetDataBytes * 8;
  const termLen = Math.min(4, maxBits - bits.length);
  for (let i = 0; i < termLen; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = new Uint8Array(targetDataBytes);
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j++) val = (val << 1) | bits[i + j];
    codewords[i / 8] = val;
  }
  let pos = bits.length / 8;
  let padIdx = 0;
  while (pos < targetDataBytes) {
    codewords[pos++] = padIdx % 2 === 0 ? 0xec : 0x11;
    padIdx++;
  }
  return codewords;
}

function bchFormat(ecLevel, maskId) {
  const data = (FORMAT_EC_BITS[ecLevel] << 3) | maskId;
  let d = data << 10;
  const poly = 0b10100110111;
  for (let bit = 14; bit >= 10; bit--) {
    if ((d >>> bit) & 1) d ^= poly << (bit - 10);
  }
  return ((data << 10) | d) ^ 0x5412;
}

function bchVersion(version) {
  let d = version << 12;
  const poly = 0b1111100100101;
  for (let bit = 17; bit >= 12; bit--) {
    if ((d >>> bit) & 1) d ^= poly << (bit - 12);
  }
  return (version << 12) | d;
}

function maskCondition(maskId, r, c) {
  switch (maskId) {
    case 0: return ((r + c) & 1) === 0;
    case 1: return (r & 1) === 0;
    case 2: return (c % 3) === 0;
    case 3: return ((r + c) % 3) === 0;
    case 4: return (((r >> 1) + Math.floor(c / 3)) & 1) === 0;
    case 5: return ((r * c) & 1) + ((r * c) % 3) === 0;
    case 6: return ((((r * c) & 1) + ((r * c) % 3)) & 1) === 0;
    case 7: return ((((r + c) & 1) + ((r * c) % 3)) & 1) === 0;
    default: return false;
  }
}

function penaltyScore(grid, size) {
  let score = 0;
  // Rule 1: horizontal and vertical runs >= 5
  for (let r = 0; r < size; r++) {
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      if (grid[r][c] === grid[r][c - 1]) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c++) {
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      if (grid[r][c] === grid[r - 1][c]) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  // Rule 2: 2x2 blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) score += 3;
    }
  }
  // Rule 3: finder-like 1:1:3:1:1 patterns
  const patA = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
  const patB = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c <= size - 11; c++) {
      let okA = true, okB = true;
      for (let k = 0; k < 11; k++) {
        if (grid[r][c + k] !== patA[k]) okA = false;
        if (grid[r][c + k] !== patB[k]) okB = false;
      }
      if (okA || okB) score += 40;
    }
  }
  for (let c = 0; c < size; c++) {
    for (let r = 0; r <= size - 11; r++) {
      let okA = true, okB = true;
      for (let k = 0; k < 11; k++) {
        if (grid[r + k][c] !== patA[k]) okA = false;
        if (grid[r + k][c] !== patB[k]) okB = false;
      }
      if (okA || okB) score += 40;
    }
  }
  // Rule 4: dark module balance
  let dark = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) if (grid[r][c]) dark++;
  }
  const pct = (dark * 100) / (size * size);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

function buildMatrixBase(version) {
  const size = 17 + 4 * version;
  const mod = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  const reserved = Array.from({ length: size }, () => new Uint8Array(size));

  const setFixed = (r, c, val) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    mod[r][c] = val ? 1 : 0;
    reserved[r][c] = 1;
  };

  const placeFinder = (top, left) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const rr = top + r;
        const cc = left + c;
        if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
        const isDark =
          r >= 0 && r <= 6 && c >= 0 && c <= 6 &&
          (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
        setFixed(rr, cc, isDark);
      }
    }
  };

  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  // Alignment patterns MUST be placed before timing patterns so centers on row/col 6 are not skipped
  const coords = ALIGNMENT_PATTERNS[version - 1];
  for (const cr of coords) {
    for (const cc of coords) {
      if (reserved[cr][cc]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const isDark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          setFixed(cr + dr, cc + dc, isDark);
        }
      }
    }
  }

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    if (!reserved[6][i]) setFixed(6, i, (i & 1) === 0);
    if (!reserved[i][6]) setFixed(i, 6, (i & 1) === 0);
  }

  // Format information placeholders (populated per mask)
  for (let i = 0; i <= 8; i++) {
    if (!reserved[8][i]) setFixed(8, i, false);
    if (!reserved[i][8]) setFixed(i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    setFixed(8, size - 1 - i, false);
    if (i < 7) setFixed(size - 1 - i, 8, false);
  }
  // Dark module
  setFixed(4 * version + 9, 8, true);

  // Version info blocks (V >= 7)
  if (version >= 7) {
    const vBits = bchVersion(version);
    for (let i = 0; i < 18; i++) {
      const bit = Boolean((vBits >>> i) & 1);
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFixed(r, c, bit);
      setFixed(c, r, bit);
    }
  }

  return { size, mod, reserved };
}

function writeFormatInfo(grid, size, ecLevel, maskId) {
  const f = bchFormat(ecLevel, maskId);
  for (let i = 0; i < 15; i++) {
    const bit = (f >>> i) & 1;
    // Vertical copy along col 8
    if (i < 6) grid[i][8] = bit;
    else if (i < 8) grid[i + 1][8] = bit;
    else grid[size - 15 + i][8] = bit;
    // Horizontal copy along row 8
    if (i < 8) grid[8][size - i - 1] = bit;
    else if (i < 9) grid[8][15 - i] = bit;
    else grid[8][14 - i] = bit;
  }
}

export function encodeQr(input, { ecLevel = 'L', version = null } = {}) {
  const level = ecLevel in RS_TABLE ? ecLevel : 'L';
  const chosen = chooseMinVersion(input, level, version || 1);
  const ver = version && version >= chosen.version ? version : chosen.version;
  const isAlpha = chosen.isAlpha;

  const blocks = getRsBlocks(ver, level);
  const dataBytes = totalDataBytes(ver, level);
  const codewords = encodeBitStream(input, isAlpha, ver, dataBytes);

  // Split into RS blocks & interleave
  const dataSlices = [];
  const ecSlices = [];
  let offset = 0;
  let maxDataLen = 0;
  let maxEcLen = 0;
  for (const b of blocks) {
    const slice = codewords.slice(offset, offset + b.data);
    offset += b.data;
    const ec = rsComputeEc(slice, b.total - b.data);
    dataSlices.push(slice);
    ecSlices.push(ec);
    if (slice.length > maxDataLen) maxDataLen = slice.length;
    if (ec.length > maxEcLen) maxEcLen = ec.length;
  }

  const stream = [];
  for (let i = 0; i < maxDataLen; i++) {
    for (const s of dataSlices) if (i < s.length) stream.push(s[i]);
  }
  for (let i = 0; i < maxEcLen; i++) {
    for (const e of ecSlices) if (i < e.length) stream.push(e[i]);
  }

  const { size, mod, reserved } = buildMatrixBase(ver);
  // Zig-zag bit placement
  const bitAt = (idx) => {
    const byteIdx = idx >> 3;
    if (byteIdx >= stream.length) return 0;
    return (stream[byteIdx] >>> (7 - (idx & 7))) & 1;
  };

  let bitIdx = 0;
  let upward = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (!reserved[r][c]) {
          mod[r][c] = bitAt(bitIdx++);
        }
      }
    }
    upward = !upward;
  }

  // Evaluate all 8 masks
  let bestMask = 0;
  let bestScore = Infinity;
  let bestGrid = null;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = mod.map((row) => Uint8Array.from(row));
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!reserved[r][c] && maskCondition(mask, r, c)) {
          candidate[r][c] ^= 1;
        }
      }
    }
    writeFormatInfo(candidate, size, level, mask);
    const sc = penaltyScore(candidate, size);
    if (sc < bestScore) {
      bestScore = sc;
      bestMask = mask;
      bestGrid = candidate;
    }
  }

  return {
    version: ver,
    size,
    ecLevel: level,
    mode: isAlpha ? 'alphanumeric' : 'byte',
    mask: bestMask,
    modules: bestGrid,
  };
}

export function renderQrSvg(qr, { quiet = 4, darkColor = '#171a15', lightColor = '#f7f1e5' } = {}) {
  const total = qr.size + quiet * 2;
  let path = '';
  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r][c]) {
        path += `M${c + quiet},${r + quiet}h1v1h-1z`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges" role="img" aria-label="PQCC QR v${qr.version}"><rect width="100%" height="100%" fill="${lightColor}"/><path d="${path}" fill="${darkColor}"/></svg>`;
}

// ---------- Base45 (RFC 9285) ----------

export function base45Encode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 2) {
    if (i + 1 < bytes.length) {
      const n = (bytes[i] << 8) | bytes[i + 1];
      const e = Math.floor(n / 2025);
      const rem = n % 2025;
      const d = Math.floor(rem / 45);
      const c = rem % 45;
      out += BASE45_ALPHABET[c] + BASE45_ALPHABET[d] + BASE45_ALPHABET[e];
    } else {
      const n = bytes[i];
      const d = Math.floor(n / 45);
      const c = n % 45;
      out += BASE45_ALPHABET[c] + BASE45_ALPHABET[d];
    }
  }
  return out;
}

export function base45Decode(str) {
  const out = [];
  for (let i = 0; i < str.length; i += 3) {
    if (i + 2 < str.length) {
      const c = BASE45_MAP.get(str[i]);
      const d = BASE45_MAP.get(str[i + 1]);
      const e = BASE45_MAP.get(str[i + 2]);
      if (c === undefined || d === undefined || e === undefined) {
        throw new Error('Invalid Base45 character');
      }
      const n = c + d * 45 + e * 2025;
      if (n > 65535) throw new Error('Base45 triplet overflow');
      out.push((n >> 8) & 0xff, n & 0xff);
    } else if (i + 1 < str.length) {
      const c = BASE45_MAP.get(str[i]);
      const d = BASE45_MAP.get(str[i + 1]);
      if (c === undefined || d === undefined) throw new Error('Invalid Base45 character');
      const n = c + d * 45;
      if (n > 255) throw new Error('Base45 pair overflow');
      out.push(n);
    } else {
      throw new Error('Truncated Base45 trailing character');
    }
  }
  return new Uint8Array(out);
}

// ---------- IEEE 802.3 CRC-32 ----------

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return ((c ^ 0xffffffff) >>> 0);
}

// ---------- PQCC Air-Gapped QR Protocol (pqcc/qr/v1) ----------
// Binary signature packet: [magic=0x51 (1B)][param (1B)][digest (32B)][pkLen (2B BE)][sigLen (2B BE)][pk][sig]
// Never contains any secret seed (§8 #16).

export const QR_FRAME_HEADER_LEN = 21; // "PQCC1" (5) + idx(2 hex) + total(2 hex) + sid(4 hex) + crc32(8 hex)

const ACTION_CODES = ['request', 'execute', 'cancel', 'veto', 'erc1271'];

function writeUintBE(buf, offset, len, value) {
  let v = BigInt(value);
  for (let i = len - 1; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function readBigUintBE(buf, offset, len) {
  let v = 0n;
  for (let i = 0; i < len; i++) {
    v = (v << 8n) | BigInt(buf[offset + i]);
  }
  return v;
}

// Compact Alphanumeric intent packet ("PQCCREQ1" + Base45) so single-frame digest QRs stay V8/V9 (~53x53).
export function encodeCompactIntentQr({
  chainId,
  vault,
  action = 'request',
  targetId = 0,
  asset = '0x0000000000000000000000000000000000000000',
  symbol = 'ETH',
  to = '0x0000000000000000000000000000000000000000',
  amountRaw = 0n,
  deadline = 0,
  param = 44,
  digest,
}) {
  if (!isHex(digest, 32)) throw new Error('Invalid digest');
  if (!isAddress(vault) || !isAddress(asset) || !isAddress(to)) {
    throw new Error('vault, asset, and to must be 20-byte addresses');
  }
  if (action === 'erc1271') {
    throw new Error('Compact PQCCREQ1 cannot carry rawHash for ERC-1271; use JSON intent format');
  }
  const actionIdx = ACTION_CODES.indexOf(action);
  if (actionIdx < 0) throw new Error(`Unsupported QR action: ${action}`);
  const idNum = BigInt(targetId);
  const chainNum = BigInt(chainId);
  const dlNum = BigInt(deadline);
  const amtNum = BigInt(amountRaw);
  if (idNum < 0n || idNum > 0xffffffffn) throw new Error('targetId exceeds uint32 range');
  if (chainNum < 0n || chainNum >= (1n << 64n)) throw new Error('chainId exceeds uint64 range');
  if (dlNum < 0n || dlNum >= (1n << 64n)) throw new Error('deadline exceeds uint64 range');
  if (amtNum < 0n || amtNum >= (1n << 256n)) throw new Error('amountRaw exceeds uint256 range');
  const symBytes = new TextEncoder().encode(String(symbol || 'ETH').slice(0, 12));
  const buf = new Uint8Array(148 + symBytes.length);
  buf[0] = 0x50;
  buf[1] = Number(param);
  buf[2] = actionIdx;
  writeUintBE(buf, 3, 8, chainId);
  buf.set(hexToBytes(vault), 11);
  writeUintBE(buf, 31, 4, targetId);
  buf.set(hexToBytes(asset), 35);
  buf.set(hexToBytes(to), 55);
  writeUintBE(buf, 75, 32, amountRaw);
  writeUintBE(buf, 107, 8, deadline);
  buf.set(hexToBytes(digest), 115);
  buf[147] = symBytes.length;
  buf.set(symBytes, 148);
  return 'PQCCREQ1' + base45Encode(buf);
}

export function decodeIntentQr(text) {
  const clean = String(text || '').replace(/^\s+/, '').replace(/[\r\n]+$/, '');
  if (clean.startsWith('PQCCREQ1')) {
    const buf = base45Decode(clean.slice(8));
    if (buf.length < 148 || buf[0] !== 0x50) throw new Error('Invalid PQCCREQ1 header');
    const param = buf[1];
    const action = ACTION_CODES[buf[2]];
    if (!action || action === 'erc1271') throw new Error('Unknown or unsupported PQCCREQ1 action');
    const symLen = buf[147];
    if (buf.length !== 148 + symLen) throw new Error('Truncated PQCCREQ1 packet');
    const symbol = new TextDecoder().decode(buf.slice(148, 148 + symLen));
    return {
      schema: 'pqcc/qr-intent/v1',
      param,
      action,
      chainId: Number(readBigUintBE(buf, 3, 8)),
      vault: toChecksumAddress(bytesToHex(buf.slice(11, 31))),
      targetId: Number(readBigUintBE(buf, 31, 4)),
      asset: toChecksumAddress(bytesToHex(buf.slice(35, 55))),
      to: toChecksumAddress(bytesToHex(buf.slice(55, 75))),
      amountRaw: readBigUintBE(buf, 75, 32).toString(),
      deadline: Number(readBigUintBE(buf, 107, 8)),
      digest: bytesToHex(buf.slice(115, 147)),
      symbol,
    };
  }
  const parsed = JSON.parse(clean);
  if (
    parsed?.schema !== 'pqcc/qr-intent/v1'
    || !isHex(parsed?.digest, 32)
    || !ACTION_CODES.includes(parsed?.action)
  ) {
    throw new Error('Unrecognized intent QR format');
  }
  if (!isAddress(parsed.vault)) throw new Error('Intent QR vault must be a valid address');
  if (parsed.action === 'erc1271') {
    if (!isHex(parsed.rawHash, 32)) throw new Error('ERC-1271 intent QR must include 32-byte rawHash');
  } else if (parsed.action === 'request' || parsed.action === 'execute') {
    if (!isAddress(parsed.asset) || !isAddress(parsed.to)) {
      throw new Error('Transfer intent QR must include valid asset and recipient addresses');
    }
  }
  return parsed;
}

export function encodeSignaturePacket({ param, digestHex, publicKeyHex, signatureHex }) {
  if (!isHex(digestHex, 32)) throw new Error('Digest must be 32 bytes');
  const pk = hexToBytes(publicKeyHex);
  const sig = hexToBytes(signatureHex);
  const digest = hexToBytes(digestHex);
  const out = new Uint8Array(1 + 1 + 32 + 2 + 2 + pk.length + sig.length);
  out[0] = 0x51;
  out[1] = Number(param);
  out.set(digest, 2);
  out[34] = (pk.length >> 8) & 0xff;
  out[35] = pk.length & 0xff;
  out[36] = (sig.length >> 8) & 0xff;
  out[37] = sig.length & 0xff;
  out.set(pk, 38);
  out.set(sig, 38 + pk.length);
  return out;
}

export function decodeSignaturePacket(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 38 || bytes[0] !== 0x51) {
    throw new Error('Invalid PQCC signature packet magic');
  }
  const param = bytes[1];
  const digest = bytesToHex(bytes.slice(2, 34));
  const pkLen = (bytes[34] << 8) | bytes[35];
  const sigLen = (bytes[36] << 8) | bytes[37];
  if (bytes.length !== 38 + pkLen + sigLen) {
    throw new Error('Truncated or padded PQCC signature packet');
  }
  return {
    param,
    digest,
    publicKey: bytesToHex(bytes.slice(38, 38 + pkLen)),
    signature: bytesToHex(bytes.slice(38 + pkLen)),
  };
}

export function encodeIntentQrPayload({
  chainId,
  vault,
  action = 'request',
  targetId = 0,
  asset = '0x0000000000000000000000000000000000000000',
  symbol = 'ETH',
  to = '0x0000000000000000000000000000000000000000',
  amountDisplay = '0',
  amountRaw = '0',
  deadline = 0,
  param = 44,
  rawHash = null,
  digest,
}) {
  if (!isHex(digest, 32)) throw new Error('Invalid digest');
  if (action === 'erc1271' && !isHex(rawHash, 32)) {
    throw new Error('ERC-1271 intent payload requires 32-byte rawHash');
  }
  const payload = {
    schema: 'pqcc/qr-intent/v1',
    chainId: Number(chainId),
    vault: isAddress(vault) ? toChecksumAddress(vault) : vault,
    action,
    targetId: Number(targetId),
    asset: isAddress(asset) ? toChecksumAddress(asset) : asset,
    symbol,
    to: isAddress(to) ? toChecksumAddress(to) : to,
    amountDisplay: String(amountDisplay),
    amountRaw: String(amountRaw),
    deadline: Number(deadline),
    param: Number(param),
    digest,
  };
  if (rawHash) payload.rawHash = rawHash;
  return JSON.stringify(payload);
}

export function splitSignatureIntoQrFrames(packetBytes, { version = 12, ecLevel = 'L', sessionTag = null } = {}) {
  const maxAlphaChars = capacityForVersion(version, ecLevel, true);
  const maxPayloadAlpha = maxAlphaChars - QR_FRAME_HEADER_LEN;
  if (maxPayloadAlpha < 6) throw new Error(`QR V${version}-${ecLevel} too small for framing header`);

  // Every 3 Base45 chars encode cleanly 2 raw bytes
  const rawChunkBytes = Math.floor(maxPayloadAlpha / 3) * 2;
  const total = Math.ceil(packetBytes.length / rawChunkBytes);
  if (total > 255) throw new Error('Too many QR frames (>255); raise target QR version');

  const checksum = crc32(packetBytes);
  const sid = (sessionTag ?? (checksum & 0xffff)).toString(16).toUpperCase().padStart(4, '0').slice(0, 4);
  const crcHex = checksum.toString(16).toUpperCase().padStart(8, '0');
  const totalHex = total.toString(16).toUpperCase().padStart(2, '0');

  const frames = [];
  for (let i = 0; i < total; i++) {
    const slice = packetBytes.slice(i * rawChunkBytes, Math.min(packetBytes.length, (i + 1) * rawChunkBytes));
    const idxHex = i.toString(16).toUpperCase().padStart(2, '0');
    const b45 = base45Encode(slice);
    frames.push(`PQCC1${idxHex}${totalHex}${sid}${crcHex}${b45}`);
  }
  return {
    version,
    ecLevel,
    rawBytes: packetBytes.length,
    rawChunkBytes,
    totalFrames: total,
    sid,
    crcHex,
    frames,
  };
}

export class PqQrAssembler {
  constructor() {
    this.reset();
  }

  reset() {
    this.sid = null;
    this.crcHex = null;
    this.total = 0;
    this.chunks = new Map();
  }

  feed(frameText) {
    // Strip leading whitespace and trailing line breaks ONLY; trailing ASCII spaces may be Base45 char #36.
    const clean = String(frameText || '').replace(/^\s+/, '').replace(/[\r\n]+$/, '');
    if (!clean.startsWith('PQCC1') || clean.length < QR_FRAME_HEADER_LEN + 2) {
      throw new Error('Not a PQCC1 QR frame');
    }
    const idxHex = clean.slice(5, 7);
    const totalHex = clean.slice(7, 9);
    const sid = clean.slice(9, 13);
    const crcHex = clean.slice(13, 21);
    const b45 = clean.slice(21);

    if (!/^[0-9A-Fa-f]{2}$/.test(idxHex) || !/^[0-9A-Fa-f]{2}$/.test(totalHex) || !/^[0-9A-Fa-f]{8}$/.test(crcHex)) {
      throw new Error('Malformed PQCC1 frame header');
    }
    const idx = parseInt(idxHex, 16);
    const total = parseInt(totalHex, 16);
    if (total < 1 || idx >= total) {
      throw new Error('Malformed PQCC1 frame indices');
    }
    if (this.sid && (this.sid !== sid || this.crcHex !== crcHex || this.total !== total)) {
      this.reset();
    }
    this.sid = sid;
    this.crcHex = crcHex;
    this.total = total;
    this.chunks.set(idx, base45Decode(b45));

    const complete = this.chunks.size === this.total;
    if (!complete) {
      return { complete: false, received: this.chunks.size, total: this.total, sid: this.sid };
    }

    let fullLen = 0;
    const ordered = [];
    for (let i = 0; i < this.total; i++) {
      const part = this.chunks.get(i);
      if (!part) throw new Error(`Missing QR frame #${i}`);
      ordered.push(part);
      fullLen += part.length;
    }
    const full = new Uint8Array(fullLen);
    let offset = 0;
    for (const part of ordered) {
      full.set(part, offset);
      offset += part.length;
    }
    const actualCrc = crc32(full).toString(16).toUpperCase().padStart(8, '0');
    if (actualCrc !== this.crcHex) {
      throw new Error(`CRC mismatch after reassembly (expected ${this.crcHex}, got ${actualCrc})`);
    }
    const packet = decodeSignaturePacket(full);
    return {
      complete: true,
      received: this.total,
      total: this.total,
      sid: this.sid,
      packet,
    };
  }
}
