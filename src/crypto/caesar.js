import { floorMod } from '../utils/modMath.js';
import { assertNonEmptyText, parseStrictIntInRange } from '../utils/validators.js';

/**
 * Caesar Cipher implementation following the lecture specification:
 * - Maps A-Z / a-z to 0..25
 * - Encryption: C = (p + k) mod 26
 * - Decryption: p = (C - k) mod 26
 * - Shift key k in range 1..25
 * - Preserves letter case, spaces, and punctuation
 */

/**
 * Validates and parses the Caesar shift key (1..25).
 * @param {number | string} rawKey
 * @returns {number}
 */
export function validateCaesarKey(rawKey) {
  return parseStrictIntInRange(rawKey, 1, 25, 'Shift key K');
}

/**
 * Core transformation for both encryption and decryption.
 * @param {string} text
 * @param {number | string} rawKey
 * @param {'encrypt' | 'decrypt'} mode
 * @returns {{ result: string, key: number, mode: string, steps: Array<object> }}
 */
function transformCaesar(text, rawKey, mode) {
  assertNonEmptyText(text, mode === 'encrypt' ? 'Plaintext' : 'Ciphertext');
  const key = validateCaesarKey(rawKey);
  const delta = mode === 'encrypt' ? key : -key;

  const steps = [];
  let result = '';

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const code = ch.charCodeAt(0);

    const isUpper = code >= 65 && code <= 90;
    const isLower = code >= 97 && code <= 122;

    if (!isUpper && !isLower) {
      result += ch;
      steps.push({
        index: i,
        inputChar: ch,
        isLetter: false,
        inputVal: null,
        outputVal: null,
        outputChar: ch,
        formula: 'Preserved (non-alphabetic)',
      });
      continue;
    }

    const base = isUpper ? 65 : 97;
    const inputVal = code - base;
    const outputVal = floorMod(inputVal + delta, 26);
    const outputChar = String.fromCharCode(base + outputVal);
    result += outputChar;

    const opSymbol = mode === 'encrypt' ? '+' : '-';
    steps.push({
      index: i,
      inputChar: ch,
      isLetter: true,
      inputVal,
      outputVal,
      outputChar,
      formula: `(${inputVal} ${opSymbol} ${key}) mod 26 = ${outputVal}`,
    });
  }

  return { result, key, mode, steps };
}

/**
 * Encrypts plaintext using Caesar Cipher: C = (p + k) mod 26.
 * @param {string} plaintext
 * @param {number | string} shiftKey
 */
export function encryptCaesar(plaintext, shiftKey) {
  return transformCaesar(plaintext, shiftKey, 'encrypt');
}

/**
 * Decrypts ciphertext using Caesar Cipher: p = (C - k) mod 26.
 * @param {string} ciphertext
 * @param {number | string} shiftKey
 */
export function decryptCaesar(ciphertext, shiftKey) {
  return transformCaesar(ciphertext, shiftKey, 'decrypt');
}

/**
 * Generates all 25 possible shift decryptions (Figure 3.3 Brute-Force Cryptanalysis).
 * @param {string} ciphertext
 * @returns {Array<{ key: number, plaintext: string }>}
 */
export function bruteForceCaesar(ciphertext) {
  assertNonEmptyText(ciphertext, 'Ciphertext');
  const candidates = [];
  for (let k = 1; k <= 25; k += 1) {
    candidates.push({
      key: k,
      plaintext: decryptCaesar(ciphertext, k).result,
    });
  }
  return candidates;
}
