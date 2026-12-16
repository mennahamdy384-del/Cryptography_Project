import { bytesToHex, countDifferingBits, utf8ToBytes } from '../utils/encoding.js';

/**
 * Cryptographic Hashing module powered by the browser's Web Crypto API (crypto.subtle.digest).
 * - Supported algorithms in Web Crypto API: SHA-1 (deprecated), SHA-256 (lecture standard), SHA-384, SHA-512.
 * - Hashing is strictly one-way: there is NO decryption function.
 */

export const SUPPORTED_HASH_ALGORITHMS = [
  {
    id: 'SHA-256',
    name: 'SHA-256',
    bits: 256,
    hexLength: 64,
    status: 'Recommended (Course Standard)',
    deprecated: false,
  },
  {
    id: 'SHA-384',
    name: 'SHA-384',
    bits: 384,
    hexLength: 96,
    status: 'Secure (SHA-2 Family)',
    deprecated: false,
  },
  {
    id: 'SHA-512',
    name: 'SHA-512',
    bits: 512,
    hexLength: 128,
    status: 'Secure (SHA-2 Family)',
    deprecated: false,
  },
  {
    id: 'SHA-1',
    name: 'SHA-1',
    bits: 160,
    hexLength: 40,
    status: 'Deprecated (Collision attacks exist; legacy demo only)',
    deprecated: true,
  },
];

/**
 * Generates a cryptographic hash digest using Web Crypto API.
 * Note: Empty string "" IS valid input for cryptographic hash functions.
 * @param {string} message
 * @param {'SHA-256' | 'SHA-384' | 'SHA-512' | 'SHA-1'} [algorithm='SHA-256']
 */
export async function computeHashDigest(message, algorithm = 'SHA-256') {
  if (typeof message !== 'string') {
    throw new Error('Message must be a string.');
  }
  const meta = SUPPORTED_HASH_ALGORITHMS.find((a) => a.id === algorithm);
  if (!meta) {
    throw new Error(
      `Unsupported hash algorithm "${algorithm}". Supported Web Crypto algorithms: ${SUPPORTED_HASH_ALGORITHMS.map((a) => a.id).join(', ')}.`
    );
  }

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      'Web Crypto API (crypto.subtle) is unavailable in this context. Serve over HTTPS or localhost.'
    );
  }

  const inputBytes = utf8ToBytes(message);
  const digestBuffer = await subtle.digest(algorithm, inputBytes);
  const digestBytes = new Uint8Array(digestBuffer);
  const hexDigest = bytesToHex(digestBytes);

  return {
    algorithm,
    digestHex: hexDigest,
    digestBytes,
    inputByteLength: inputBytes.length,
    outputBits: meta.bits,
    outputHexLength: meta.hexLength,
    deprecated: meta.deprecated,
    status: meta.status,
  };
}

/**
 * Computes two digests and measures bit-level avalanche difference (inspired by Slide Deck 5).
 * @param {string} messageA
 * @param {string} messageB
 * @param {'SHA-256' | 'SHA-384' | 'SHA-512' | 'SHA-1'} [algorithm='SHA-256']
 */
export async function compareHashesAvalanche(messageA, messageB, algorithm = 'SHA-256') {
  const [hashA, hashB] = await Promise.all([
    computeHashDigest(messageA, algorithm),
    computeHashDigest(messageB, algorithm),
  ]);

  const differingBits = countDifferingBits(hashA.digestBytes, hashB.digestBytes);
  const totalBits = hashA.outputBits;
  const percentChanged = ((differingBits / totalBits) * 100).toFixed(2);

  return {
    algorithm,
    hashA,
    hashB,
    differingBits,
    totalBits,
    percentChanged,
  };
}
