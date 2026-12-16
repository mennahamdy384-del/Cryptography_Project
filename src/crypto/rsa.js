import { bigExtendedGcd, bigGcd, bigModInverse, bigModPow } from '../utils/modMath.js';
import { parseBigIntInput } from '../utils/validators.js';

/**
 * Educational Textbook RSA implementation using native JavaScript BigInt.
 * Follows the six-step key generation and modular exponentiation equations
 * from the RSA Teaching Notes:
 * - n = p * q
 * - phi(n) = (p - 1)(q - 1)
 * - 1 < e < phi(n) with gcd(e, phi(n)) = 1
 * - d * e ≡ 1 (mod phi(n))
 * - Public Key = (e, n), Private Key = (d, n)
 * - Encryption: C = M^e mod n (0 <= M < n)
 * - Decryption: M = C^d mod n
 *
 * Security Warning: Unpadded textbook RSA is strictly for educational demonstration
 * and is NOT secure for real-world cryptographic use.
 */

const SMALL_PRIMES = [
  2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n, 59n, 61n, 67n, 71n,
  73n, 79n, 83n, 89n, 97n,
];

/**
 * Deterministic Miller-Rabin primality test (exact for all 64-bit integers and reliable well beyond).
 * @param {bigint} n
 * @returns {boolean}
 */
export function isPrimeBigInt(n) {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }

  let d = n - 1n;
  let s = 0n;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s += 1n;
  }

  const bases = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];
  for (const a of bases) {
    if (a >= n) break;
    let x = bigModPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let composite = true;
    for (let r = 1n; r < s; r += 1n) {
      x = (x * x) % n;
      if (x === n - 1n) {
        composite = false;
        break;
      }
    }
    if (composite) return false;
  }
  return true;
}

/**
 * Generates RSA keys from primes p, q and optional public exponent e.
 * If e is omitted, picks the smallest valid coprime odd integer (or 65537 if < phi(n)).
 * @param {string | bigint} rawP
 * @param {string | bigint} rawQ
 * @param {string | bigint | null} [rawE=null]
 */
export function generateRsaKeys(rawP, rawQ, rawE = null) {
  const p = parseBigIntInput(rawP, 'Prime p');
  const q = parseBigIntInput(rawQ, 'Prime q');

  if (!isPrimeBigInt(p)) {
    throw new Error(`p = ${p} is not a prime number.`);
  }
  if (!isPrimeBigInt(q)) {
    throw new Error(`q = ${q} is not a prime number.`);
  }
  if (p === q) {
    throw new Error('Primes p and q must be distinct (p ≠ q).');
  }

  const n = p * q;
  if (n <= 3n) {
    throw new Error('Modulus n = p × q is too small. Choose larger primes.');
  }
  const phi = (p - 1n) * (q - 1n);

  let e;
  if (rawE !== null && String(rawE).trim() !== '') {
    e = parseBigIntInput(rawE, 'Public exponent e');
    if (e <= 1n || e >= phi) {
      throw new Error(`Public exponent e must satisfy 1 < e < φ(n) (${phi}).`);
    }
    if (bigGcd(e, phi) !== 1n) {
      throw new Error(
        `Invalid e = ${e}: gcd(${e}, ${phi}) = ${bigGcd(e, phi)} ≠ 1. Choose an exponent coprime to φ(n).`
      );
    }
  } else {
    if (65537n < phi && bigGcd(65537n, phi) === 1n) {
      e = 65537n;
    } else {
      e = 3n;
      while (e < phi && bigGcd(e, phi) !== 1n) {
        e += 2n;
      }
      if (e >= phi) {
        throw new Error('Could not find a valid public exponent e for this φ(n).');
      }
    }
  }

  const euclid = bigExtendedGcd(e, phi);
  const d = bigModInverse(e, phi);
  if (d === null) {
    throw new Error('Modular multiplicative inverse d does not exist.');
  }

  // List sample valid e values up to min(phi - 1, 50) for educational display
  const validESamples = [];
  const cap = phi < 50n ? phi : 50n;
  for (let cand = 2n; cand < cap; cand += 1n) {
    if (bigGcd(cand, phi) === 1n) {
      validESamples.push(cand.toString());
    }
  }

  return {
    p: p.toString(),
    q: q.toString(),
    n: n.toString(),
    phi: phi.toString(),
    e: e.toString(),
    d: d.toString(),
    publicKey: { e: e.toString(), n: n.toString() },
    privateKey: { d: d.toString(), n: n.toString() },
    extendedEuclidSteps: euclid.steps,
    validESamples,
  };
}

/**
 * Generates a random prime BigInt of a given bit length (e.g., 16 or 32 bits for fast browser demos).
 * @param {number} bits
 * @returns {bigint}
 */
export function generateRandomPrime(bits = 16) {
  const cryptoObj = globalThis.crypto;
  const byteLen = Math.ceil(bits / 8);
  const minVal = 1n << BigInt(bits - 1);

  for (let attempt = 0; attempt < 5000; attempt += 1) {
    let candidate = 0n;
    if (cryptoObj?.getRandomValues) {
      const buf = new Uint8Array(byteLen);
      cryptoObj.getRandomValues(buf);
      for (const byte of buf) {
        candidate = (candidate << 8n) | BigInt(byte);
      }
      candidate &= (1n << BigInt(bits)) - 1n;
    } else {
      candidate = minVal + BigInt(Math.floor(Math.random() * Number(minVal)));
    }
    candidate |= minVal | 1n;
    if (isPrimeBigInt(candidate)) {
      return candidate;
    }
  }
  throw new Error('Failed to generate a random prime.');
}

/**
 * Encrypts a single integer M (0 <= M < n) using C = M^e mod n.
 * @param {string | bigint} rawM
 * @param {string | bigint} rawE
 * @param {string | bigint} rawN
 */
export function encryptRsaInteger(rawM, rawE, rawN) {
  const m = parseBigIntInput(rawM, 'Plaintext integer M');
  const e = parseBigIntInput(rawE, 'Public exponent e');
  const n = parseBigIntInput(rawN, 'Modulus n');

  if (n <= 1n) throw new Error('Modulus n must be greater than 1.');
  if (e <= 0n) throw new Error('Public exponent e must be positive.');
  if (m < 0n || m >= n) {
    throw new Error(`Plaintext integer M must satisfy 0 ≤ M < n (0 ≤ ${m} < ${n}).`);
  }

  const c = bigModPow(m, e, n);
  return {
    m: m.toString(),
    c: c.toString(),
    formula: `C = ${m}^${e} mod ${n} = ${c}`,
  };
}

/**
 * Decrypts a single integer C (0 <= C < n) using M = C^d mod n.
 * @param {string | bigint} rawC
 * @param {string | bigint} rawD
 * @param {string | bigint} rawN
 */
export function decryptRsaInteger(rawC, rawD, rawN) {
  const c = parseBigIntInput(rawC, 'Ciphertext integer C');
  const d = parseBigIntInput(rawD, 'Private exponent d');
  const n = parseBigIntInput(rawN, 'Modulus n');

  if (n <= 1n) throw new Error('Modulus n must be greater than 1.');
  if (d <= 0n) throw new Error('Private exponent d must be positive.');
  if (c < 0n || c >= n) {
    throw new Error(`Ciphertext integer C must satisfy 0 ≤ C < n (0 ≤ ${c} < ${n}).`);
  }

  const m = bigModPow(c, d, n);
  return {
    c: c.toString(),
    m: m.toString(),
    formula: `M = ${c}^${d} mod ${n} = ${m}`,
  };
}

/**
 * Encrypts a UTF-8 string byte-by-byte using textbook RSA (requires n > 255).
 * Returns comma-separated BigInt ciphertext integers and per-character steps.
 * @param {string} text
 * @param {string | bigint} rawE
 * @param {string | bigint} rawN
 */
export function encryptRsaText(text, rawE, rawN) {
  if (typeof text !== 'string' || text.length === 0) {
    throw new Error('Plaintext cannot be empty.');
  }
  const e = parseBigIntInput(rawE, 'Public exponent e');
  const n = parseBigIntInput(rawN, 'Modulus n');
  if (n <= 255n) {
    throw new Error(
      `Text mode encodes each byte (0..255), so modulus n must be > 255 (current n = ${n}). Use Numeric mode for tiny classroom primes or generate larger primes.`
    );
  }

  const bytes = new TextEncoder().encode(text);
  const steps = [];
  const ciphers = [];

  for (let i = 0; i < bytes.length; i += 1) {
    const m = BigInt(bytes[i]);
    const c = bigModPow(m, e, n);
    ciphers.push(c.toString());
    steps.push({
      index: i,
      char: bytes[i] >= 32 && bytes[i] <= 126 ? String.fromCharCode(bytes[i]) : `0x${bytes[i].toString(16)}`,
      m: m.toString(),
      c: c.toString(),
    });
  }

  return {
    result: ciphers.join(' '),
    steps,
  };
}

/**
 * Decrypts space/comma-separated ciphertext integers back into UTF-8 text.
 * @param {string} ciphertextList
 * @param {string | bigint} rawD
 * @param {string | bigint} rawN
 */
export function decryptRsaText(ciphertextList, rawD, rawN) {
  if (typeof ciphertextList !== 'string' || ciphertextList.trim().length === 0) {
    throw new Error('Ciphertext integer list cannot be empty.');
  }
  const d = parseBigIntInput(rawD, 'Private exponent d');
  const n = parseBigIntInput(rawN, 'Modulus n');

  const tokens = ciphertextList.trim().split(/[\s,]+/);
  const bytes = new Uint8Array(tokens.length);
  const steps = [];

  for (let i = 0; i < tokens.length; i += 1) {
    const c = parseBigIntInput(tokens[i], `Ciphertext token #${i + 1}`);
    if (c < 0n || c >= n) {
      throw new Error(`Ciphertext value ${c} must satisfy 0 ≤ C < n (${n}).`);
    }
    const m = bigModPow(c, d, n);
    if (m < 0n || m > 255n) {
      throw new Error(
        `Decrypted value ${m} is outside valid byte range (0..255). Check your private key (d, n).`
      );
    }
    bytes[i] = Number(m);
    steps.push({
      index: i,
      c: c.toString(),
      m: m.toString(),
      char: bytes[i] >= 32 && bytes[i] <= 126 ? String.fromCharCode(bytes[i]) : `0x${bytes[i].toString(16)}`,
    });
  }

  const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  return { result: text, steps };
}
