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
 * Data Encryption Standard (DES / FIPS 46-3) educational implementation.
 * - 64-bit block size, 64-bit key (56 effective bits + 8 parity bits ignored by PC-1)
 * - 16 Feistel rounds with 48-bit round keys
 * - Supports Hex (exact 64-bit block / multi-block) and UTF-8 Text (PKCS#7 padded)
 *
 * Academic Warning: DES uses a 56-bit key and is cryptographically obsolete.
 * It must NOT be used to protect real-world sensitive data.
 */

// Initial Permutation (IP) — 64 bits
const IP = [
  58, 50, 42, 34, 26, 18, 10, 2,
  60, 52, 44, 36, 28, 20, 12, 4,
  62, 54, 46, 38, 30, 22, 14, 6,
  64, 56, 48, 40, 32, 24, 16, 8,
  57, 49, 41, 33, 25, 17,  9, 1,
  59, 51, 43, 35, 27, 19, 11, 3,
  61, 53, 45, 37, 29, 21, 13, 5,
  63, 55, 47, 39, 31, 23, 15, 7,
];

// Inverse Initial Permutation (IP^-1) — 64 bits
const IP_INV = [
  40, 8, 48, 16, 56, 24, 64, 32,
  39, 7, 47, 15, 55, 23, 63, 31,
  38, 6, 46, 14, 54, 22, 62, 30,
  37, 5, 45, 13, 53, 21, 61, 29,
  36, 4, 44, 12, 52, 20, 60, 28,
  35, 3, 43, 11, 51, 19, 59, 27,
  34, 2, 42, 10, 50, 18, 58, 26,
  33, 1, 41,  9, 49, 17, 57, 25,
];

// Expansion Permutation (E) — 32 bits -> 48 bits
const E_TABLE = [
  32,  1,  2,  3,  4,  5,
   4,  5,  6,  7,  8,  9,
   8,  9, 10, 11, 12, 13,
  12, 13, 14, 15, 16, 17,
  16, 17, 18, 19, 20, 21,
  20, 21, 22, 23, 24, 25,
  24, 25, 26, 27, 28, 29,
  28, 29, 30, 31, 32,  1,
];

// Permutation Function (P) — 32 bits -> 32 bits
const P_TABLE = [
  16,  7, 20, 21, 29, 12, 28, 17,
   1, 15, 23, 26,  5, 18, 31, 10,
   2,  8, 24, 14, 32, 27,  3,  9,
  19, 13, 30,  6, 22, 11,  4, 25,
];

// Permuted Choice 1 (PC-1) — 64 bits -> 56 bits (drops parity bits 8,16,...,64)
const PC1 = [
  57, 49, 41, 33, 25, 17,  9,
   1, 58, 50, 42, 34, 26, 18,
  10,  2, 59, 51, 43, 35, 27,
  19, 11,  3, 60, 52, 44, 36,
  63, 55, 47, 39, 31, 23, 15,
   7, 62, 54, 46, 38, 30, 22,
  14,  6, 61, 53, 45, 37, 29,
  21, 13,  5, 28, 20, 12,  4,
];

// Permuted Choice 2 (PC-2) — 56 bits -> 48 bits
const PC2 = [
  14, 17, 11, 24,  1,  5,  3, 28,
  15,  6, 21, 10, 23, 19, 12,  4,
  26,  8, 16,  7, 27, 20, 13,  2,
  41, 52, 31, 37, 47, 55, 30, 40,
  51, 45, 33, 48, 44, 49, 39, 56,
  34, 53, 46, 42, 50, 36, 29, 32,
];

// Left circular shift schedule for rounds 1..16
const KEY_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

// Standard FIPS 46-3 S-Boxes (S1 through S8)
const S_BOXES = [
  // S1
  [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
    [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
    [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
    [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
  ],
  // S2
  [
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
    [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
    [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
    [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
  ],
  // S3
  [
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
    [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
    [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
    [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
  ],
  // S4
  [
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
    [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
    [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
    [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
  ],
  // S5
  [
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
    [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
    [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
    [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
  ],
  // S6
  [
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
    [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
    [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
    [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
  ],
  // S7
  [
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
    [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
    [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
    [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
  ],
  // S8
  [
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
    [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
    [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
    [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
  ],
];

/** Convert Uint8Array into array of 0/1 bits (big-endian per byte). */
function bytesToBits(bytes) {
  const bits = [];
  for (let i = 0; i < bytes.length; i += 1) {
    for (let b = 7; b >= 0; b -= 1) {
      bits.push((bytes[i] >> b) & 1);
    }
  }
  return bits;
}

/** Convert array of 0/1 bits (length multiple of 8) into Uint8Array. */
function bitsToBytes(bits) {
  const bytes = new Uint8Array(bits.length / 8);
  for (let i = 0; i < bytes.length; i += 1) {
    let val = 0;
    for (let b = 0; b < 8; b += 1) {
      val = (val << 1) | bits[i * 8 + b];
    }
    bytes[i] = val;
  }
  return bytes;
}

/** Permutes a bit array using a 1-based lookup table. */
function permute(bits, table) {
  return table.map((pos) => bits[pos - 1]);
}

/** XORs two equal-length bit arrays. */
function xorBits(a, b) {
  return a.map((bit, i) => bit ^ b[i]);
}

/** Left circular shift of a bit array by `count` positions. */
function rotateLeft(bits, count) {
  return bits.slice(count).concat(bits.slice(0, count));
}

/** Formats 48-bit round key as eight 6-bit hex nibbles (matching Stallings Table 4.2 notation). */
function format48BitKeyStallings(bits48) {
  let out = '';
  for (let i = 0; i < 48; i += 6) {
    let val = 0;
    for (let j = 0; j < 6; j += 1) {
      val = (val << 1) | bits48[i + j];
    }
    out += val.toString(16).padStart(2, '0');
  }
  return out;
}

/** Formats 48-bit round key as compact 12-char hex. */
function format48BitKeyCompact(bits48) {
  return bytesToHex(bitsToBytes(bits48));
}

/**
 * Validates and parses a 64-bit DES key from 16 hex characters (or exact 8 UTF-8 bytes).
 * Never silently truncates or pads keys.
 * @param {string} keyInput
 * @param {'hex' | 'text'} keyFormat
 * @returns {Uint8Array} 8-byte key
 */
export function parseDesKey(keyInput, keyFormat = 'hex') {
  if (typeof keyInput !== 'string' || keyInput.trim().length === 0) {
    throw new Error('DES key cannot be empty.');
  }
  if (keyFormat === 'hex') {
    const cleaned = normalizeHex(keyInput);
    if (cleaned.length !== 16) {
      throw new Error(
        `DES key in Hex format must be exactly 16 hex characters (64 bits; 56 effective bits + 8 parity bits). Received ${cleaned.length} hex characters.`
      );
    }
    return hexToBytes(cleaned);
  }
  const bytes = utf8ToBytes(keyInput);
  if (bytes.length !== 8) {
    throw new Error(
      `DES key in Text format must be exactly 8 bytes (64 bits). Received ${bytes.length} bytes.`
    );
  }
  return bytes;
}

/**
 * Generates the 16 48-bit DES round keys from an 8-byte key.
 * @param {Uint8Array} keyBytes
 */
export function generateDesSubkeys(keyBytes) {
  const keyBits = bytesToBits(keyBytes);
  const pc1Bits = permute(keyBits, PC1);
  let left = pc1Bits.slice(0, 28);
  let right = pc1Bits.slice(28, 56);

  const subkeys = [];
  for (let round = 0; round < 16; round += 1) {
    left = rotateLeft(left, KEY_SHIFTS[round]);
    right = rotateLeft(right, KEY_SHIFTS[round]);
    const combined = left.concat(right);
    const roundKey = permute(combined, PC2);
    subkeys.push({
      round: round + 1,
      shift: KEY_SHIFTS[round],
      bits: roundKey,
      hexCompact: format48BitKeyCompact(roundKey),
      hexSixBitGroups: format48BitKeyStallings(roundKey),
    });
  }
  return { pc1Hex: bytesToHex(bitsToBytes(pc1Bits)), subkeys };
}

/**
 * DES Feistel round function F(R, K_i):
 * Expansion (E) -> XOR K_i -> 8 S-Boxes -> Permutation (P).
 * @param {number[]} right32
 * @param {number[]} roundKey48
 */
function manglerFunction(right32, roundKey48) {
  const expanded48 = permute(right32, E_TABLE);
  const xored48 = xorBits(expanded48, roundKey48);

  const sboxOut32 = [];
  for (let box = 0; box < 8; box += 1) {
    const chunk = xored48.slice(box * 6, box * 6 + 6);
    const row = (chunk[0] << 1) | chunk[5];
    const col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4];
    const val = S_BOXES[box][row][col];
    for (let b = 3; b >= 0; b -= 1) {
      sboxOut32.push((val >> b) & 1);
    }
  }

  const pOut32 = permute(sboxOut32, P_TABLE);
  return {
    expandedHex: format48BitKeyCompact(expanded48),
    xoredHex: format48BitKeyCompact(xored48),
    sboxHex: bytesToHex(bitsToBytes(sboxOut32)),
    pHex: bytesToHex(bitsToBytes(pOut32)),
    outputBits: pOut32,
  };
}

/**
 * Processes a single 8-byte (64-bit) block through DES encryption or decryption.
 * @param {Uint8Array} block8
 * @param {Array<object>} subkeys
 * @param {'encrypt' | 'decrypt'} mode
 */
export function processDesBlock(block8, subkeys, mode) {
  if (block8.length !== 8) {
    throw new Error('DES block must be exactly 8 bytes (64 bits).');
  }

  const inputBits = bytesToBits(block8);
  const afterIp = permute(inputBits, IP);
  let L = afterIp.slice(0, 32);
  let R = afterIp.slice(32, 64);

  const ipLeftHex = bytesToHex(bitsToBytes(L));
  const ipRightHex = bytesToHex(bitsToBytes(R));

  const rounds = [];
  for (let i = 0; i < 16; i += 1) {
    const keyObj = mode === 'encrypt' ? subkeys[i] : subkeys[15 - i];
    const fInfo = manglerFunction(R, keyObj.bits);
    const nextL = R;
    const nextR = xorBits(L, fInfo.outputBits);

    L = nextL;
    R = nextR;

    rounds.push({
      round: i + 1,
      keyIndex: keyObj.round,
      roundKeyCompact: keyObj.hexCompact,
      roundKeySixBit: keyObj.hexSixBitGroups,
      leftHex: bytesToHex(bitsToBytes(L)),
      rightHex: bytesToHex(bitsToBytes(R)),
      expandedHex: fInfo.expandedHex,
      sboxHex: fInfo.sboxHex,
      pHex: fInfo.pHex,
    });
  }

  // 32-bit swap after Round 16: R16 || L16
  const preOutput = R.concat(L);
  const finalBits = permute(preOutput, IP_INV);
  const outputBytes = bitsToBytes(finalBits);

  return {
    inputHex: bytesToHex(block8),
    ipLeftHex,
    ipRightHex,
    preOutputHex: bytesToHex(bitsToBytes(preOutput)),
    outputBytes,
    outputHex: bytesToHex(outputBytes),
    rounds,
  };
}

/**
 * Encrypts input using DES (ECB block-by-block for educational clarity).
 * - In 'hex' mode: requires exact multiples of 16 hex chars (no silent truncation/padding),
 *   so textbook test vectors match bit-for-bit.
 * - In 'text' mode: encodes UTF-8 and applies explicit PKCS#7 padding to 8-byte blocks.
 * @param {string} input
 * @param {string} keyInput
 * @param {{ inputFormat?: 'hex' | 'text', keyFormat?: 'hex' | 'text' }} [options]
 */
export function encryptDes(input, keyInput, options = {}) {
  const { inputFormat = 'hex', keyFormat = 'hex' } = options;
  if (typeof input !== 'string' || input.trim().length === 0) {
    throw new Error('Plaintext input cannot be empty.');
  }

  const keyBytes = parseDesKey(keyInput, keyFormat);
  const { pc1Hex, subkeys } = generateDesSubkeys(keyBytes);

  let dataBytes;
  let paddingApplied = false;
  if (inputFormat === 'hex') {
    const cleaned = normalizeHex(input);
    if (cleaned.length % 16 !== 0) {
      throw new Error(
        `In Hex mode, DES plaintext must be a multiple of 16 hex characters (64 bits per block). Received ${cleaned.length} hex characters.`
      );
    }
    dataBytes = hexToBytes(cleaned);
  } else {
    const rawBytes = utf8ToBytes(input);
    dataBytes = pkcs7Pad(rawBytes, 8);
    paddingApplied = true;
  }

  const blockTraces = [];
  const outBytes = new Uint8Array(dataBytes.length);

  for (let offset = 0; offset < dataBytes.length; offset += 8) {
    const block = dataBytes.slice(offset, offset + 8);
    const trace = processDesBlock(block, subkeys, 'encrypt');
    outBytes.set(trace.outputBytes, offset);
    blockTraces.push({ blockIndex: offset / 8 + 1, ...trace });
  }

  return {
    resultHex: bytesToHex(outBytes),
    keyHex: bytesToHex(keyBytes),
    pc1Hex,
    inputHex: bytesToHex(dataBytes),
    paddingApplied,
    blockCount: blockTraces.length,
    subkeys,
    blockTraces,
  };
}

/**
 * Decrypts hex ciphertext using DES.
 * - In 'hex' outputMode: returns raw 64-bit blocks in hex (matches textbook vectors).
 * - In 'text' outputMode: removes & validates PKCS#7 padding and decodes UTF-8.
 * @param {string} ciphertextHex
 * @param {string} keyInput
 * @param {{ outputFormat?: 'hex' | 'text', keyFormat?: 'hex' | 'text' }} [options]
 */
export function decryptDes(ciphertextHex, keyInput, options = {}) {
  const { outputFormat = 'hex', keyFormat = 'hex' } = options;
  if (typeof ciphertextHex !== 'string' || ciphertextHex.trim().length === 0) {
    throw new Error('Ciphertext (Hex) cannot be empty.');
  }

  const keyBytes = parseDesKey(keyInput, keyFormat);
  const { pc1Hex, subkeys } = generateDesSubkeys(keyBytes);

  const cleaned = normalizeHex(ciphertextHex);
  if (cleaned.length % 16 !== 0) {
    throw new Error(
      `DES ciphertext must be a multiple of 16 hex characters (64 bits per block). Received ${cleaned.length} hex characters.`
    );
  }
  const cipherBytes = hexToBytes(cleaned);

  const blockTraces = [];
  const decryptedBytes = new Uint8Array(cipherBytes.length);

  for (let offset = 0; offset < cipherBytes.length; offset += 8) {
    const block = cipherBytes.slice(offset, offset + 8);
    const trace = processDesBlock(block, subkeys, 'decrypt');
    decryptedBytes.set(trace.outputBytes, offset);
    blockTraces.push({ blockIndex: offset / 8 + 1, ...trace });
  }

  let resultText = null;
  let unpaddedBytes = decryptedBytes;
  if (outputFormat === 'text') {
    unpaddedBytes = pkcs7Unpad(decryptedBytes, 8);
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
    pc1Hex,
    blockCount: blockTraces.length,
    subkeys,
    blockTraces,
  };
}
