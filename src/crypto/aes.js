import {
  bytesToHex,
  bytesToUtf8,
  hexToBytes,
  normalizeHex,
  pkcs7Pad,
  pkcs7Unpad,
  utf8ToBytes,
} from '../utils/encoding.js';

/**
 * Advanced Encryption Standard (AES / FIPS-197) implementation from scratch.
 * - 128-bit block size (4x4 column-major byte State matrix)
 * - Supports AES-128 (10 rounds), AES-192 (12 rounds), AES-256 (14 rounds)
 * - Arithmetic over GF(2^8) with irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B)
 * - Records round-by-round State transformations for educational inspection
 */

// Standard AES S-Box (Table 6.2a)
const SBOX = [
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

// Standard AES Inverse S-Box (Table 6.2b)
const INV_SBOX = [
  0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
  0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
  0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
  0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
  0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
  0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
  0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
  0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
  0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
  0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
  0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
  0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
  0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
  0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
  0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
  0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

// Round constants (upper byte of Rcon[j])
const RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

export const AES_PARAMETERS = {
  128: { keyBytes: 16, nk: 4, nr: 10, expandedWords: 44 },
  192: { keyBytes: 24, nk: 6, nr: 12, expandedWords: 52 },
  256: { keyBytes: 32, nk: 8, nr: 14, expandedWords: 60 },
};

/** Multiplies byte `a` by `x` (0x02) in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1. */
function xtime(a) {
  return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
}

/** Multiplies two bytes in GF(2^8). */
export function gfMul(a, b) {
  let x = a & 0xff;
  let y = b & 0xff;
  let result = 0;
  for (let i = 0; i < 8; i += 1) {
    if (y & 1) result ^= x;
    x = xtime(x);
    y >>= 1;
  }
  return result & 0xff;
}

/** Validates and parses an AES key according to selected bit size (128, 192, or 256). */
export function parseAesKey(keyInput, keyBits = 128, keyFormat = 'hex') {
  const params = AES_PARAMETERS[keyBits];
  if (!params) {
    throw new Error('AES key size must be 128, 192, or 256 bits.');
  }
  if (typeof keyInput !== 'string' || keyInput.trim().length === 0) {
    throw new Error('AES key cannot be empty.');
  }

  if (keyFormat === 'hex') {
    const cleaned = normalizeHex(keyInput);
    const expectedHexLen = params.keyBytes * 2;
    if (cleaned.length !== expectedHexLen) {
      throw new Error(
        `AES-${keyBits} key in Hex format must be exactly ${expectedHexLen} hex characters (${params.keyBytes} bytes). Received ${cleaned.length} hex characters.`
      );
    }
    return hexToBytes(cleaned);
  }

  const bytes = utf8ToBytes(keyInput);
  if (bytes.length !== params.keyBytes) {
    throw new Error(
      `AES-${keyBits} key in Text format must be exactly ${params.keyBytes} UTF-8 bytes. Received ${bytes.length} bytes.`
    );
  }
  return bytes;
}

/**
 * Expands the cipher key into 4*(Nr + 1) 4-byte words (FIPS-197 Section 5.2).
 * @param {Uint8Array} keyBytes
 * @param {128 | 192 | 256} keyBits
 */
export function expandAesKey(keyBytes, keyBits) {
  const { nk, nr, expandedWords } = AES_PARAMETERS[keyBits];
  const w = new Array(expandedWords);

  for (let i = 0; i < nk; i += 1) {
    w[i] = [keyBytes[4 * i], keyBytes[4 * i + 1], keyBytes[4 * i + 2], keyBytes[4 * i + 3]];
  }

  for (let i = nk; i < expandedWords; i += 1) {
    let temp = [...w[i - 1]];
    if (i % nk === 0) {
      // RotWord + SubWord + Rcon
      temp = [temp[1], temp[2], temp[3], temp[0]].map((b) => SBOX[b]);
      temp[0] ^= RCON[i / nk];
    } else if (nk > 6 && i % nk === 4) {
      // Additional SubWord step required by FIPS-197 for AES-256
      temp = temp.map((b) => SBOX[b]);
    }
    w[i] = [
      w[i - nk][0] ^ temp[0],
      w[i - nk][1] ^ temp[1],
      w[i - nk][2] ^ temp[2],
      w[i - nk][3] ^ temp[3],
    ];
  }

  const roundKeysHex = [];
  for (let r = 0; r <= nr; r += 1) {
    const words = w.slice(r * 4, r * 4 + 4);
    roundKeysHex.push(words.map((word) => bytesToHex(word)).join(' '));
  }

  return { words: w, nr, roundKeysHex };
}

/** Clones a 16-byte State array (column-major: state[row + 4*col]). */
function stateToMatrixHex(state) {
  const rows = [];
  for (let r = 0; r < 4; r += 1) {
    const row = [];
    for (let c = 0; c < 4; c += 1) {
      row.push(state[r + 4 * c].toString(16).padStart(2, '0'));
    }
    rows.push(row);
  }
  return rows;
}

function addRoundKey(state, words, round) {
  const base = round * 4;
  for (let c = 0; c < 4; c += 1) {
    const word = words[base + c];
    for (let r = 0; r < 4; r += 1) {
      state[r + 4 * c] ^= word[r];
    }
  }
}

function subBytes(state) {
  for (let i = 0; i < 16; i += 1) {
    state[i] = SBOX[state[i]];
  }
}

function invSubBytes(state) {
  for (let i = 0; i < 16; i += 1) {
    state[i] = INV_SBOX[state[i]];
  }
}

function shiftRows(state) {
  // Row 1: shift left by 1
  const r1 = [state[1], state[5], state[9], state[13]];
  [state[1], state[5], state[9], state[13]] = [r1[1], r1[2], r1[3], r1[0]];
  // Row 2: shift left by 2
  const r2 = [state[2], state[6], state[10], state[14]];
  [state[2], state[6], state[10], state[14]] = [r2[2], r2[3], r2[0], r2[1]];
  // Row 3: shift left by 3
  const r3 = [state[3], state[7], state[11], state[15]];
  [state[3], state[7], state[11], state[15]] = [r3[3], r3[0], r3[1], r3[2]];
}

function invShiftRows(state) {
  // Row 1: shift right by 1
  const r1 = [state[1], state[5], state[9], state[13]];
  [state[1], state[5], state[9], state[13]] = [r1[3], r1[0], r1[1], r1[2]];
  // Row 2: shift right by 2
  const r2 = [state[2], state[6], state[10], state[14]];
  [state[2], state[6], state[10], state[14]] = [r2[2], r2[3], r2[0], r2[1]];
  // Row 3: shift right by 3
  const r3 = [state[3], state[7], state[11], state[15]];
  [state[3], state[7], state[11], state[15]] = [r3[1], r3[2], r3[3], r3[0]];
}

function mixColumns(state) {
  for (let c = 0; c < 4; c += 1) {
    const i = 4 * c;
    const s0 = state[i];
    const s1 = state[i + 1];
    const s2 = state[i + 2];
    const s3 = state[i + 3];

    state[i] = gfMul(0x02, s0) ^ gfMul(0x03, s1) ^ s2 ^ s3;
    state[i + 1] = s0 ^ gfMul(0x02, s1) ^ gfMul(0x03, s2) ^ s3;
    state[i + 2] = s0 ^ s1 ^ gfMul(0x02, s2) ^ gfMul(0x03, s3);
    state[i + 3] = gfMul(0x03, s0) ^ s1 ^ s2 ^ gfMul(0x02, s3);
  }
}

function invMixColumns(state) {
  for (let c = 0; c < 4; c += 1) {
    const i = 4 * c;
    const s0 = state[i];
    const s1 = state[i + 1];
    const s2 = state[i + 2];
    const s3 = state[i + 3];

    state[i] = gfMul(0x0e, s0) ^ gfMul(0x0b, s1) ^ gfMul(0x0d, s2) ^ gfMul(0x09, s3);
    state[i + 1] = gfMul(0x09, s0) ^ gfMul(0x0e, s1) ^ gfMul(0x0b, s2) ^ gfMul(0x0d, s3);
    state[i + 2] = gfMul(0x0d, s0) ^ gfMul(0x09, s1) ^ gfMul(0x0e, s2) ^ gfMul(0x0b, s3);
    state[i + 3] = gfMul(0x0b, s0) ^ gfMul(0x0d, s1) ^ gfMul(0x09, s2) ^ gfMul(0x0e, s3);
  }
}

/**
 * Encrypts a single 16-byte block and records full stage-by-stage matrices.
 * @param {Uint8Array} block16
 * @param {{ words: number[][], nr: number, roundKeysHex: string[] }} expanded
 */
export function encryptAesBlock(block16, expanded) {
  const { words, nr, roundKeysHex } = expanded;
  const state = new Uint8Array(block16);
  const rounds = [];

  const initialHex = bytesToHex(state);
  addRoundKey(state, words, 0);
  rounds.push({
    round: 0,
    label: 'Initial AddRoundKey',
    roundKeyHex: roundKeysHex[0],
    afterAddRoundKey: stateToMatrixHex(state),
    hexAfterRound: bytesToHex(state),
  });

  for (let r = 1; r <= nr; r += 1) {
    const startMatrix = stateToMatrixHex(state);
    subBytes(state);
    const afterSubBytes = stateToMatrixHex(state);
    shiftRows(state);
    const afterShiftRows = stateToMatrixHex(state);

    let afterMixColumns = null;
    if (r < nr) {
      mixColumns(state);
      afterMixColumns = stateToMatrixHex(state);
    }

    addRoundKey(state, words, r);
    const afterAddRoundKey = stateToMatrixHex(state);

    rounds.push({
      round: r,
      label: r === nr ? `Round ${r} (Final — no MixColumns)` : `Round ${r}`,
      roundKeyHex: roundKeysHex[r],
      startMatrix,
      afterSubBytes,
      afterShiftRows,
      afterMixColumns,
      afterAddRoundKey,
      hexAfterRound: bytesToHex(state),
    });
  }

  return {
    initialHex,
    outputBytes: state,
    outputHex: bytesToHex(state),
    rounds,
  };
}

/**
 * Decrypts a single 16-byte block using the standard Inverse Cipher (Figure 6.3b).
 * @param {Uint8Array} block16
 * @param {{ words: number[][], nr: number, roundKeysHex: string[] }} expanded
 */
export function decryptAesBlock(block16, expanded) {
  const { words, nr, roundKeysHex } = expanded;
  const state = new Uint8Array(block16);
  const rounds = [];

  const initialHex = bytesToHex(state);
  addRoundKey(state, words, nr);
  rounds.push({
    round: 0,
    label: `Initial AddRoundKey (w[${nr * 4}..${nr * 4 + 3}])`,
    roundKeyHex: roundKeysHex[nr],
    afterAddRoundKey: stateToMatrixHex(state),
    hexAfterRound: bytesToHex(state),
  });

  for (let r = nr - 1; r >= 0; r -= 1) {
    const stepIndex = nr - r;
    const startMatrix = stateToMatrixHex(state);
    invShiftRows(state);
    const afterInvShiftRows = stateToMatrixHex(state);
    invSubBytes(state);
    const afterInvSubBytes = stateToMatrixHex(state);
    addRoundKey(state, words, r);
    const afterAddRoundKey = stateToMatrixHex(state);

    let afterInvMixColumns = null;
    if (r > 0) {
      invMixColumns(state);
      afterInvMixColumns = stateToMatrixHex(state);
    }

    rounds.push({
      round: stepIndex,
      label: r === 0 ? `Round ${stepIndex} (Final — no InvMixColumns)` : `Round ${stepIndex}`,
      roundKeyHex: roundKeysHex[r],
      startMatrix,
      afterInvShiftRows,
      afterInvSubBytes,
      afterAddRoundKey,
      afterInvMixColumns,
      hexAfterRound: bytesToHex(state),
    });
  }

  return {
    initialHex,
    outputBytes: state,
    outputHex: bytesToHex(state),
    rounds,
  };
}

/**
 * Encrypts plaintext with AES-128 / AES-192 / AES-256 (ECB block-by-block for direct vector & state inspection).
 * @param {string} input
 * @param {string} keyInput
 * @param {{ keyBits?: 128 | 192 | 256, inputFormat?: 'hex' | 'text', keyFormat?: 'hex' | 'text' }} [options]
 */
export function encryptAes(input, keyInput, options = {}) {
  const { keyBits = 128, inputFormat = 'hex', keyFormat = 'hex' } = options;
  if (typeof input !== 'string' || input.trim().length === 0) {
    throw new Error('Plaintext input cannot be empty.');
  }

  const keyBytes = parseAesKey(keyInput, keyBits, keyFormat);
  const expanded = expandAesKey(keyBytes, keyBits);

  let dataBytes;
  let paddingApplied = false;
  if (inputFormat === 'hex') {
    const cleaned = normalizeHex(input);
    if (cleaned.length % 32 !== 0) {
      throw new Error(
        `In Hex mode, AES plaintext must be a multiple of 32 hex characters (128 bits per block). Received ${cleaned.length} hex characters.`
      );
    }
    dataBytes = hexToBytes(cleaned);
  } else {
    dataBytes = pkcs7Pad(utf8ToBytes(input), 16);
    paddingApplied = true;
  }

  const blockTraces = [];
  const outBytes = new Uint8Array(dataBytes.length);

  for (let offset = 0; offset < dataBytes.length; offset += 16) {
    const block = dataBytes.slice(offset, offset + 16);
    const trace = encryptAesBlock(block, expanded);
    outBytes.set(trace.outputBytes, offset);
    blockTraces.push({ blockIndex: offset / 16 + 1, ...trace });
  }

  return {
    resultHex: bytesToHex(outBytes),
    keyHex: bytesToHex(keyBytes),
    keyBits,
    roundsCount: expanded.nr,
    roundKeysHex: expanded.roundKeysHex,
    inputHex: bytesToHex(dataBytes),
    paddingApplied,
    blockCount: blockTraces.length,
    blockTraces,
  };
}

/**
 * Decrypts AES-128 / AES-192 / AES-256 hex ciphertext.
 * @param {string} ciphertextHex
 * @param {string} keyInput
 * @param {{ keyBits?: 128 | 192 | 256, outputFormat?: 'hex' | 'text', keyFormat?: 'hex' | 'text' }} [options]
 */
export function decryptAes(ciphertextHex, keyInput, options = {}) {
  const { keyBits = 128, outputFormat = 'hex', keyFormat = 'hex' } = options;
  if (typeof ciphertextHex !== 'string' || ciphertextHex.trim().length === 0) {
    throw new Error('Ciphertext (Hex) cannot be empty.');
  }

  const keyBytes = parseAesKey(keyInput, keyBits, keyFormat);
  const expanded = expandAesKey(keyBytes, keyBits);

  const cleaned = normalizeHex(ciphertextHex);
  if (cleaned.length % 32 !== 0) {
    throw new Error(
      `AES ciphertext must be a multiple of 32 hex characters (128 bits per block). Received ${cleaned.length} hex characters.`
    );
  }
  const cipherBytes = hexToBytes(cleaned);

  const blockTraces = [];
  const decryptedBytes = new Uint8Array(cipherBytes.length);

  for (let offset = 0; offset < cipherBytes.length; offset += 16) {
    const block = cipherBytes.slice(offset, offset + 16);
    const trace = decryptAesBlock(block, expanded);
    decryptedBytes.set(trace.outputBytes, offset);
    blockTraces.push({ blockIndex: offset / 16 + 1, ...trace });
  }

  let resultText = null;
  let unpaddedBytes = decryptedBytes;
  if (outputFormat === 'text') {
    unpaddedBytes = pkcs7Unpad(decryptedBytes, 16);
    try {
      resultText = bytesToUtf8(unpaddedBytes);
    } catch {
      throw new Error('Decrypted bytes are not valid UTF-8 text. Switch output mode to Hex to inspect raw bytes.');
    }
  }

  return {
    resultHex: bytesToHex(unpaddedBytes),
    rawDecryptedHex: bytesToHex(decryptedBytes),
    resultText,
    keyHex: bytesToHex(keyBytes),
    keyBits,
    roundsCount: expanded.nr,
    roundKeysHex: expanded.roundKeysHex,
    blockCount: blockTraces.length,
    blockTraces,
  };
}
