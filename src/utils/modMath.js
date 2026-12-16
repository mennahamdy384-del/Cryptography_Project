/**
 * Modular arithmetic helpers for both Number and BigInt values.
 * Used across Caesar, Playfair, Hill, and RSA algorithms.
 */

/**
 * Computes non-negative modulo result in [0, m - 1].
 * JavaScript's `%` operator preserves sign on negative operands.
 * @param {number} value
 * @param {number} mod
 * @returns {number}
 */
export function floorMod(value, mod) {
  if (!Number.isInteger(mod) || mod <= 0) {
    throw new RangeError('Modulus must be a positive integer.');
  }
  return ((value % mod) + mod) % mod;
}

/**
 * Greatest common divisor for integers using Euclidean algorithm.
 * @param {number} a
 * @param {number} b
 * @returns {number}
 */
export function gcd(a, b) {
  let x = Math.abs(a);
  let y = Math.abs(b);
  while (y !== 0) {
    const t = y;
    y = x % y;
    x = t;
  }
  return x;
}

/**
 * Extended Euclidean algorithm returning { gcd, x, y } such that a*x + b*y = gcd.
 * @param {number} a
 * @param {number} b
 * @returns {{ gcd: number, x: number, y: number, steps: Array<object> }}
 */
export function extendedGcd(a, b) {
  let oldR = a;
  let r = b;
  let oldS = 1;
  let s = 0;
  let oldT = 0;
  let t = 1;
  const steps = [];

  while (r !== 0) {
    const q = Math.trunc(oldR / r);
    steps.push({ a: oldR, b: r, quotient: q, remainder: oldR - q * r });
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
    [oldT, t] = [t, oldT - q * t];
  }

  return { gcd: Math.abs(oldR), x: oldR < 0 ? -oldS : oldS, y: oldR < 0 ? -oldT : oldT, steps };
}

/**
 * Computes modular multiplicative inverse of `a` modulo `m`, or null if none exists.
 * @param {number} a
 * @param {number} m
 * @returns {number | null}
 */
export function modInverse(a, m) {
  const normalized = floorMod(a, m);
  const { gcd: g, x } = extendedGcd(normalized, m);
  if (g !== 1) return null;
  return floorMod(x, m);
}

/* ==========================================================================
   BigInt Arithmetic for RSA
   ========================================================================== */

/**
 * Non-negative BigInt modulo.
 * @param {bigint} value
 * @param {bigint} mod
 * @returns {bigint}
 */
export function bigFloorMod(value, mod) {
  const r = value % mod;
  return r >= 0n ? r : r + mod;
}

/**
 * BigInt greatest common divisor.
 * @param {bigint} a
 * @param {bigint} b
 * @returns {bigint}
 */
export function bigGcd(a, b) {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = y;
    y = x % y;
    x = t;
  }
  return x;
}

/**
 * BigInt Extended Euclidean Algorithm.
 * @param {bigint} a
 * @param {bigint} b
 * @returns {{ gcd: bigint, x: bigint, y: bigint, steps: Array<{ dividend: string, divisor: string, quotient: string, remainder: string }> }}
 */
export function bigExtendedGcd(a, b) {
  let oldR = a;
  let r = b;
  let oldS = 1n;
  let s = 0n;
  let oldT = 0n;
  let t = 1n;
  const steps = [];

  while (r !== 0n) {
    const q = oldR / r;
    const rem = oldR - q * r;
    steps.push({
      dividend: oldR.toString(),
      divisor: r.toString(),
      quotient: q.toString(),
      remainder: rem.toString(),
    });
    [oldR, r] = [r, rem];
    [oldS, s] = [s, oldS - q * s];
    [oldT, t] = [t, oldT - q * t];
  }

  return {
    gcd: oldR < 0n ? -oldR : oldR,
    x: oldR < 0n ? -oldS : oldS,
    y: oldR < 0n ? -oldT : oldT,
    steps,
  };
}

/**
 * BigInt modular multiplicative inverse: returns d in [0, m-1] such that (a * d) % m === 1n, or null.
 * @param {bigint} a
 * @param {bigint} m
 * @returns {bigint | null}
 */
export function bigModInverse(a, m) {
  if (m <= 1n) return null;
  const norm = bigFloorMod(a, m);
  const { gcd: g, x } = bigExtendedGcd(norm, m);
  if (g !== 1n) return null;
  return bigFloorMod(x, m);
}

/**
 * Fast BigInt modular exponentiation (square-and-multiply): (base^exp) mod mod.
 * @param {bigint} base
 * @param {bigint} exp
 * @param {bigint} mod
 * @returns {bigint}
 */
export function bigModPow(base, exp, mod) {
  if (mod <= 0n) throw new RangeError('Modulus must be positive.');
  if (exp < 0n) throw new RangeError('Exponent must be non-negative.');
  if (mod === 1n) return 0n;

  let result = 1n;
  let b = bigFloorMod(base, mod);
  let e = exp;

  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}
