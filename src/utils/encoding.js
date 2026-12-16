/**
 * Byte, Hexadecimal, UTF-8, and PKCS#7 padding helpers for DES, AES, and Hashing.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Converts a UTF-8 string into a Uint8Array of bytes.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function utf8ToBytes(str) {
  return textEncoder.encode(str);
}

/**
 * Converts a Uint8Array back into a UTF-8 string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToUtf8(bytes) {
  return textDecoder.decode(bytes);
}

/**
 * Normalizes a hex string by stripping optional whitespace, validating characters and even length.
 * @param {string} hex
 * @returns {string} lowercase hex without spaces
 */
export function normalizeHex(hex) {
  if (typeof hex !== 'string') {
    throw new Error('Hex input must be a string.');
  }
  const cleaned = hex.replace(/\s+/g, '').toLowerCase();
  if (cleaned.length === 0) {
    throw new Error('Hex input cannot be empty.');
  }
  if (cleaned.length % 2 !== 0) {
    throw new Error('Hex input must have an even number of hexadecimal characters.');
  }
  if (!/^[0-9a-f]+$/.test(cleaned)) {
    throw new Error('Hex input may only contain characters 0-9 and a-f.');
  }
  return cleaned;
}

/**
 * Converts a hex string (spaces allowed) into a Uint8Array.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  const cleaned = normalizeHex(hex);
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < cleaned.length; i += 2) {
    bytes[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
  }
  return bytes;
}

/**
 * Converts a Uint8Array (or byte array) to a lowercase hex string.
 * @param {Uint8Array | number[]} bytes
 * @param {string} [separator='']
 * @returns {string}
 */
export function bytesToHex(bytes, separator = '') {
  return Array.from(bytes, (b) => (b & 0xff).toString(16).padStart(2, '0')).join(separator);
}

/**
 * Applies PKCS#7 padding for a given blockSize (e.g. 8 for DES, 16 for AES).
 * Always appends 1..blockSize bytes so unpadding is unambiguous.
 * @param {Uint8Array} bytes
 * @param {number} blockSize
 * @returns {Uint8Array}
 */
export function pkcs7Pad(bytes, blockSize) {
  const rem = bytes.length % blockSize;
  const padLen = rem === 0 ? blockSize : blockSize - rem;
  const out = new Uint8Array(bytes.length + padLen);
  out.set(bytes);
  out.fill(padLen, bytes.length);
  return out;
}

/**
 * Removes and strictly validates PKCS#7 padding.
 * @param {Uint8Array} bytes
 * @param {number} blockSize
 * @returns {Uint8Array}
 */
export function pkcs7Unpad(bytes, blockSize) {
  if (bytes.length === 0 || bytes.length % blockSize !== 0) {
    throw new Error('Invalid padded block length.');
  }
  const padLen = bytes[bytes.length - 1];
  if (padLen < 1 || padLen > blockSize) {
    throw new Error('Invalid PKCS#7 padding value. Check that the key and ciphertext are correct.');
  }
  for (let i = bytes.length - padLen; i < bytes.length; i += 1) {
    if (bytes[i] !== padLen) {
      throw new Error('Corrupted PKCS#7 padding bytes. Check that the key and ciphertext are correct.');
    }
  }
  return bytes.slice(0, bytes.length - padLen);
}

/**
 * Counts differing bits between two equal-length byte arrays (for Avalanche Effect demonstrations).
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {number}
 */
export function countDifferingBits(a, b) {
  const len = Math.min(a.length, b.length);
  let diff = 0;
  for (let i = 0; i < len; i += 1) {
    let x = a[i] ^ b[i];
    while (x > 0) {
      diff += x & 1;
      x >>= 1;
    }
  }
  return diff;
}
