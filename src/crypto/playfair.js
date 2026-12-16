import { floorMod } from '../utils/modMath.js';
import { assertNonEmptyText } from '../utils/validators.js';

/**
 * Playfair Cipher implementation aligned strictly with the lecture slides:
 * - 5x5 matrix built from keyword (uppercase, deduplicated, J merged into I, filled A-Z)
 * - 3 ingestion rules:
 *   1. Clean & unify: strip non-letters, uppercase, replace J -> I
 *   2. Duplicate splitter: insert 'X' between identical letters in a pair (fallback 'Z' if pair is 'XX')
 *   3. Odd-length padding: append 'X', or 'Z' if last letter is already 'X'
 * - Geometric rules:
 *   1. Same Row: +1 mod 5 right (encrypt) / -1 mod 5 left (decrypt)
 *   2. Same Column: +1 mod 5 down (encrypt) / -1 mod 5 up (decrypt)
 *   3. Rectangle: horizontal corner swap (same row, other letter's column)
 */

const PLAYFAIR_ALPHABET = 'ABCDEFGHIKLMNOPQRSTUVWXYZ'; // 25 letters (I and J merged)

/**
 * Sanitizes text to uppercase A-Z with J replaced by I.
 * @param {string} raw
 * @returns {string}
 */
export function sanitizePlayfairLetters(raw) {
  return String(raw ?? '')
    .toUpperCase()
    .replace(/[^A-Z]/g, '')
    .replace(/J/g, 'I');
}

/**
 * Builds the 5x5 Playfair key matrix and coordinate lookup map.
 * @param {string} keyword
 * @returns {{ grid: string[][], positions: Map<string, { row: number, col: number }>, sanitizedKey: string }}
 */
export function buildPlayfairMatrix(keyword) {
  assertNonEmptyText(keyword, 'Keyword');
  const cleanKey = sanitizePlayfairLetters(keyword);
  if (cleanKey.length === 0) {
    throw new Error('Keyword must contain at least one English letter (A-Z).');
  }

  const seen = new Set();
  const ordered = [];

  for (const ch of cleanKey) {
    if (!seen.has(ch)) {
      seen.add(ch);
      ordered.push(ch);
    }
  }

  for (const ch of PLAYFAIR_ALPHABET) {
    if (!seen.has(ch)) {
      seen.add(ch);
      ordered.push(ch);
    }
  }

  const grid = [];
  const positions = new Map();

  for (let r = 0; r < 5; r += 1) {
    const row = [];
    for (let c = 0; c < 5; c += 1) {
      const letter = ordered[r * 5 + c];
      row.push(letter);
      positions.set(letter, { row: r, col: c });
    }
    grid.push(row);
  }

  // Allow direct lookup for 'J' as well, mapped to the 'I' cell
  positions.set('J', positions.get('I'));

  return { grid, positions, sanitizedKey: cleanKey };
}

/**
 * Preprocesses plaintext into Playfair digraphs following the 3 lecture rules.
 * @param {string} plaintext
 * @returns {{ cleaned: string, pairs: string[], hadDuplicateSplits: boolean, hadOddPadding: boolean }}
 */
export function preparePlayfairDigraphs(plaintext) {
  assertNonEmptyText(plaintext, 'Plaintext');
  const cleaned = sanitizePlayfairLetters(plaintext);
  if (cleaned.length === 0) {
    throw new Error('Plaintext must contain at least one English letter (A-Z).');
  }

  const pairs = [];
  let hadDuplicateSplits = false;
  let hadOddPadding = false;
  let i = 0;

  while (i < cleaned.length) {
    const first = cleaned[i];

    if (i + 1 >= cleaned.length) {
      // Odd-length padding: append 'X', or 'Z' if final letter is already 'X'
      const padChar = first === 'X' ? 'Z' : 'X';
      pairs.push(`${first}${padChar}`);
      hadOddPadding = true;
      i += 1;
      break;
    }

    const second = cleaned[i + 1];
    if (first === second) {
      // Duplicate splitter: insert 'X' between identical letters (use 'Z' if both are 'X')
      const splitter = first === 'X' ? 'Z' : 'X';
      pairs.push(`${first}${splitter}`);
      hadDuplicateSplits = true;
      i += 1;
    } else {
      pairs.push(`${first}${second}`);
      i += 2;
    }
  }

  return { cleaned, pairs, hadDuplicateSplits, hadOddPadding };
}

/**
 * Splits ciphertext into digraphs after validation (must have even letter count).
 * @param {string} ciphertext
 * @returns {{ cleaned: string, pairs: string[] }}
 */
export function parseCiphertextDigraphs(ciphertext) {
  assertNonEmptyText(ciphertext, 'Ciphertext');
  const cleaned = sanitizePlayfairLetters(ciphertext);
  if (cleaned.length === 0) {
    throw new Error('Ciphertext must contain English letters (A-Z).');
  }
  if (cleaned.length % 2 !== 0) {
    throw new Error(
      `Playfair ciphertext must contain an even number of letters (found ${cleaned.length}).`
    );
  }
  const pairs = [];
  for (let i = 0; i < cleaned.length; i += 2) {
    pairs.push(cleaned.slice(i, i + 2));
  }
  return { cleaned, pairs };
}

/**
 * Applies Playfair geometric transformation to a single digraph.
 * @param {string} pair
 * @param {string[][]} grid
 * @param {Map<string, { row: number, col: number }>} positions
 * @param {'encrypt' | 'decrypt'} mode
 */
function transformDigraph(pair, grid, positions, mode) {
  const shift = mode === 'encrypt' ? 1 : -1;
  const a = pair[0];
  const b = pair[1];
  const posA = positions.get(a);
  const posB = positions.get(b);

  let outPosA;
  let outPosB;
  let rule;

  if (posA.row === posB.row) {
    rule = mode === 'encrypt' ? 'Same Row (Shift Right)' : 'Same Row (Shift Left)';
    outPosA = { row: posA.row, col: floorMod(posA.col + shift, 5) };
    outPosB = { row: posB.row, col: floorMod(posB.col + shift, 5) };
  } else if (posA.col === posB.col) {
    rule = mode === 'encrypt' ? 'Same Column (Shift Down)' : 'Same Column (Shift Up)';
    outPosA = { row: floorMod(posA.row + shift, 5), col: posA.col };
    outPosB = { row: floorMod(posB.row + shift, 5), col: posB.col };
  } else {
    rule = 'Rectangle (Corner Swap)';
    outPosA = { row: posA.row, col: posB.col };
    outPosB = { row: posB.row, col: posA.col };
  }

  const outA = grid[outPosA.row][outPosA.col];
  const outB = grid[outPosB.row][outPosB.col];

  return {
    inputPair: pair,
    outputPair: `${outA}${outB}`,
    coordA: posA,
    coordB: posB,
    outCoordA: outPosA,
    outCoordB: outPosB,
    rule,
  };
}

/**
 * Encrypts plaintext using the Playfair Cipher.
 * @param {string} plaintext
 * @param {string} keyword
 */
export function encryptPlayfair(plaintext, keyword) {
  const { grid, positions } = buildPlayfairMatrix(keyword);
  const { cleaned, pairs, hadDuplicateSplits, hadOddPadding } = preparePlayfairDigraphs(plaintext);
  const steps = pairs.map((pair) => transformDigraph(pair, grid, positions, 'encrypt'));
  const rawResult = steps.map((s) => s.outputPair).join('');
  const groupedResult = steps.map((s) => s.outputPair).join(' ');

  return {
    result: rawResult,
    groupedResult,
    cleanedInput: cleaned,
    pairs,
    hadDuplicateSplits,
    hadOddPadding,
    grid,
    steps,
  };
}

/**
 * Decrypts ciphertext using the Playfair Cipher.
 * Note: Filler 'X'/'Z' characters remain visible in the recovered digraphs, as
 * contextual removal depends on linguistic interpretation.
 * @param {string} ciphertext
 * @param {string} keyword
 */
export function decryptPlayfair(ciphertext, keyword) {
  const { grid, positions } = buildPlayfairMatrix(keyword);
  const { cleaned, pairs } = parseCiphertextDigraphs(ciphertext);
  const steps = pairs.map((pair) => transformDigraph(pair, grid, positions, 'decrypt'));
  const rawResult = steps.map((s) => s.outputPair).join('');
  const groupedResult = steps.map((s) => s.outputPair).join(' ');

  return {
    result: rawResult,
    groupedResult,
    cleanedInput: cleaned,
    pairs,
    grid,
    steps,
  };
}
