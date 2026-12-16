import { floorMod, gcd, modInverse } from '../utils/modMath.js';
import { assertNonEmptyText } from '../utils/validators.js';

/**
 * Hill Cipher implementation over Z_26 using column vectors:
 * - A = 0, B = 1, ..., Z = 25
 * - Supports 2x2 and 3x3 key matrices
 * - Encryption: C = (K * P) mod 26
 * - Decryption: P = (K^-1 * C) mod 26
 * - Key validity check: gcd(det(K) mod 26, 26) === 1
 */

export const VALID_DETERMINANTS_MOD_26 = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];

/**
 * Validates matrix shape (2x2 or 3x3) and normalizes entries into Z_26.
 * @param {number[][]} matrix
 * @returns {{ rawMatrix: number[][], modMatrix: number[][], size: number }}
 */
export function validateHillMatrixShape(matrix) {
  if (!Array.isArray(matrix) || (matrix.length !== 2 && matrix.length !== 3)) {
    throw new Error('Hill key matrix must be either 2×2 or 3×3.');
  }
  const size = matrix.length;
  const rawMatrix = [];
  const modMatrix = [];

  for (let r = 0; r < size; r += 1) {
    if (!Array.isArray(matrix[r]) || matrix[r].length !== size) {
      throw new Error(`Row ${r + 1} of the key matrix must have ${size} entries.`);
    }
    const rawRow = [];
    const modRow = [];
    for (let c = 0; c < size; c += 1) {
      const val = Number(matrix[r][c]);
      if (!Number.isInteger(val)) {
        throw new Error(`Matrix entry [${r + 1}, ${c + 1}] must be an integer.`);
      }
      rawRow.push(val);
      modRow.push(floorMod(val, 26));
    }
    rawMatrix.push(rawRow);
    modMatrix.push(modRow);
  }

  return { rawMatrix, modMatrix, size };
}

/**
 * Computes exact integer determinant of a 2x2 or 3x3 matrix.
 * @param {number[][]} m
 * @returns {number}
 */
export function computeDeterminant(m) {
  if (m.length === 2) {
    return m[0][0] * m[1][1] - m[0][1] * m[1][0];
  }
  return (
    m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1]) -
    m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0]) +
    m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0])
  );
}

/**
 * Computes the adjugate matrix modulo 26 for a 2x2 or 3x3 matrix.
 * @param {number[][]} m
 * @returns {number[][]}
 */
export function computeAdjugateMod26(m) {
  if (m.length === 2) {
    return [
      [floorMod(m[1][1], 26), floorMod(-m[0][1], 26)],
      [floorMod(-m[1][0], 26), floorMod(m[0][0], 26)],
    ];
  }

  const adj = Array.from({ length: 3 }, () => [0, 0, 0]);
  for (let r = 0; r < 3; r += 1) {
    for (let c = 0; c < 3; c += 1) {
      const sub = [];
      for (let sr = 0; sr < 3; sr += 1) {
        if (sr === r) continue;
        const rowVals = [];
        for (let sc = 0; sc < 3; sc += 1) {
          if (sc === c) continue;
          rowVals.push(m[sr][sc]);
        }
        sub.push(rowVals);
      }
      const minor = sub[0][0] * sub[1][1] - sub[0][1] * sub[1][0];
      const sign = (r + c) % 2 === 0 ? 1 : -1;
      // Adjugate is the transpose of the cofactor matrix
      adj[c][r] = floorMod(sign * minor, 26);
    }
  }
  return adj;
}

/**
 * Validates invertibility of key matrix K modulo 26 and returns its full analysis + inverse.
 * @param {number[][]} matrix
 */
export function analyzeHillKey(matrix) {
  const { rawMatrix, modMatrix, size } = validateHillMatrixShape(matrix);
  const rawDeterminant = computeDeterminant(rawMatrix);
  const determinantMod26 = floorMod(rawDeterminant, 26);
  const gcdValue = gcd(determinantMod26, 26);
  const isInvertible = gcdValue === 1;

  if (!isInvertible) {
    return {
      size,
      rawMatrix,
      modMatrix,
      rawDeterminant,
      determinantMod26,
      gcdValue,
      isInvertible: false,
      detInverse: null,
      adjugateMatrix: null,
      inverseMatrix: null,
      error: `Invalid Hill key matrix: det(K) = ${rawDeterminant} ≡ ${determinantMod26} (mod 26), and gcd(${determinantMod26}, 26) = ${gcdValue} ≠ 1. Determinant mod 26 cannot be divisible by 2 or 13.`,
    };
  }

  const detInverse = modInverse(determinantMod26, 26);
  const adjugateMatrix = computeAdjugateMod26(modMatrix);
  const inverseMatrix = adjugateMatrix.map((row) =>
    row.map((val) => floorMod(detInverse * val, 26))
  );

  return {
    size,
    rawMatrix,
    modMatrix,
    rawDeterminant,
    determinantMod26,
    gcdValue,
    isInvertible: true,
    detInverse,
    adjugateMatrix,
    inverseMatrix,
    error: null,
  };
}

/**
 * Multiplies an n x n matrix by an n-element column vector modulo 26.
 * @param {number[][]} matrix
 * @param {number[]} vector
 */
function multiplyMatrixVectorMod26(matrix, vector) {
  const n = matrix.length;
  const rawProducts = [];
  const outputVector = [];

  for (let r = 0; r < n; r += 1) {
    const terms = [];
    let sum = 0;
    for (let c = 0; c < n; c += 1) {
      const prod = matrix[r][c] * vector[c];
      terms.push(`${matrix[r][c]}×${vector[c]}`);
      sum += prod;
    }
    rawProducts.push({ terms: terms.join(' + '), sum, mod: floorMod(sum, 26) });
    outputVector.push(floorMod(sum, 26));
  }

  return { rawProducts, outputVector };
}

/**
 * Cleans text to uppercase A-Z for Hill Cipher.
 * @param {string} text
 * @returns {string}
 */
function cleanAlpha(text) {
  return String(text ?? '')
    .toUpperCase()
    .replace(/[^A-Z]/g, '');
}

/**
 * Encrypts plaintext using Hill Cipher: C ≡ (K * P) mod 26.
 * Incomplete trailing blocks are padded with 'X' (23).
 * @param {string} plaintext
 * @param {number[][]} keyMatrix
 */
export function encryptHill(plaintext, keyMatrix) {
  assertNonEmptyText(plaintext, 'Plaintext');
  const analysis = analyzeHillKey(keyMatrix);
  if (!analysis.isInvertible) {
    throw new Error(analysis.error);
  }

  const cleaned = cleanAlpha(plaintext);
  if (cleaned.length === 0) {
    throw new Error('Plaintext must contain at least one English letter (A-Z).');
  }

  const n = analysis.size;
  let padded = cleaned;
  let paddingAdded = 0;
  while (padded.length % n !== 0) {
    padded += 'X';
    paddingAdded += 1;
  }

  const steps = [];
  let result = '';

  for (let i = 0; i < padded.length; i += n) {
    const blockText = padded.slice(i, i + n);
    const inputVector = Array.from(blockText, (ch) => ch.charCodeAt(0) - 65);
    const { rawProducts, outputVector } = multiplyMatrixVectorMod26(analysis.modMatrix, inputVector);
    const outputText = outputVector.map((v) => String.fromCharCode(65 + v)).join('');
    result += outputText;

    steps.push({
      blockIndex: i / n + 1,
      inputText: blockText,
      inputVector,
      rawProducts,
      outputVector,
      outputText,
    });
  }

  return {
    result,
    cleanedInput: cleaned,
    paddedInput: padded,
    paddingAdded,
    keyAnalysis: analysis,
    steps,
  };
}

/**
 * Decrypts ciphertext using Hill Cipher: P ≡ (K^-1 * C) mod 26.
 * @param {string} ciphertext
 * @param {number[][]} keyMatrix
 */
export function decryptHill(ciphertext, keyMatrix) {
  assertNonEmptyText(ciphertext, 'Ciphertext');
  const analysis = analyzeHillKey(keyMatrix);
  if (!analysis.isInvertible) {
    throw new Error(analysis.error);
  }

  const cleaned = cleanAlpha(ciphertext);
  if (cleaned.length === 0) {
    throw new Error('Ciphertext must contain English letters (A-Z).');
  }

  const n = analysis.size;
  if (cleaned.length % n !== 0) {
    throw new Error(
      `Ciphertext length (${cleaned.length}) must be a multiple of the matrix size (${n}).`
    );
  }

  const steps = [];
  let result = '';

  for (let i = 0; i < cleaned.length; i += n) {
    const blockText = cleaned.slice(i, i + n);
    const inputVector = Array.from(blockText, (ch) => ch.charCodeAt(0) - 65);
    const { rawProducts, outputVector } = multiplyMatrixVectorMod26(
      analysis.inverseMatrix,
      inputVector
    );
    const outputText = outputVector.map((v) => String.fromCharCode(65 + v)).join('');
    result += outputText;

    steps.push({
      blockIndex: i / n + 1,
      inputText: blockText,
      inputVector,
      rawProducts,
      outputVector,
      outputText,
    });
  }

  return {
    result,
    cleanedInput: cleaned,
    keyAnalysis: analysis,
    steps,
  };
}

/**
 * Converts a 4-letter or 9-letter keyword into a 2x2 or 3x3 numeric matrix (A=0..Z=25).
 * @param {string} keyword
 * @param {2 | 3} size
 * @returns {number[][]}
 */
export function keywordToHillMatrix(keyword, size) {
  const clean = cleanAlpha(keyword);
  const expected = size * size;
  if (clean.length !== expected) {
    throw new Error(`Keyword for a ${size}×${size} matrix must contain exactly ${expected} letters.`);
  }
  const matrix = [];
  for (let r = 0; r < size; r += 1) {
    const row = [];
    for (let c = 0; c < size; c += 1) {
      row.push(clean.charCodeAt(r * size + c) - 65);
    }
    matrix.push(row);
  }
  return matrix;
}
