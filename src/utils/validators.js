/**
 * Shared input validation helpers with clear, educational error messages.
 */

/**
 * Ensures input text is a non-empty string.
 * @param {string} text
 * @param {string} [label='Input text']
 */
export function assertNonEmptyText(text, label = 'Input text') {
  if (typeof text !== 'string' || text.trim().length === 0) {
    throw new Error(`${label} cannot be empty.`);
  }
}

/**
 * Parses and validates an integer within [min, max].
 * @param {string | number} raw
 * @param {number} min
 * @param {number} max
 * @param {string} label
 * @returns {number}
 */
export function parseStrictIntInRange(raw, min, max, label) {
  if (raw === '' || raw === null || raw === undefined) {
    throw new Error(`${label} is required.`);
  }
  const str = String(raw).trim();
  if (!/^-?\d+$/.test(str)) {
    throw new Error(`${label} must be a whole integer.`);
  }
  const num = Number(str);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new Error(`${label} must be an integer between ${min} and ${max}.`);
  }
  return num;
}

/**
 * Parses a positive BigInt string.
 * @param {string | bigint} raw
 * @param {string} label
 * @returns {bigint}
 */
export function parseBigIntInput(raw, label) {
  if (typeof raw === 'bigint') return raw;
  const str = String(raw ?? '').trim();
  if (!/^-?\d+$/.test(str)) {
    throw new Error(`${label} must be a valid integer.`);
  }
  return BigInt(str);
}
