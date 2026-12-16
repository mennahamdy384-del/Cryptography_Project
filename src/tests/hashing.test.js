import { describe, expect, it } from 'vitest';
import { compareHashesAvalanche, computeHashDigest } from '../crypto/hashing.js';

describe('Cryptographic Hashing (Web Crypto API)', () => {
  it('matches exact SHA-256 vectors from Slide Deck 5', async () => {
    const resA = await computeHashDigest('Hello Bob', 'SHA-256');
    expect(resA.digestHex).toBe(
      '2d6a12ffc0a952fbd09f8909de4e0e4b20ba2b906cd12ac22bbef4ee5bd9003e'
    );

    const resB = await computeHashDigest('Hello Bob!', 'SHA-256');
    expect(resB.digestHex).toBe(
      '42ba8354db263a6a5a9f74d6b7ceb4c962a3d8fd58a41969e521eb0222455415'
    );
  });

  it('handles empty string and supports SHA-1, SHA-384, and SHA-512', async () => {
    const emptySha256 = await computeHashDigest('', 'SHA-256');
    expect(emptySha256.digestHex).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );

    const sha384 = await computeHashDigest('Hello Bob', 'SHA-384');
    expect(sha384.digestHex).toHaveLength(96);

    const sha512 = await computeHashDigest('Hello Bob', 'SHA-512');
    expect(sha512.digestHex).toHaveLength(128);

    const sha1 = await computeHashDigest('Hello Bob', 'SHA-1');
    expect(sha1.digestHex).toHaveLength(40);
    expect(sha1.deprecated).toBe(true);
  });

  it('demonstrates the avalanche effect between similar inputs', async () => {
    const cmp = await compareHashesAvalanche('Hello Bob', 'Hello Bob!', 'SHA-256');
    expect(cmp.totalBits).toBe(256);
    expect(cmp.differingBits).toBeGreaterThan(100);
  });

  it('rejects unsupported hash algorithm names', async () => {
    await expect(computeHashDigest('test', 'MD5')).rejects.toThrow();
  });
});
