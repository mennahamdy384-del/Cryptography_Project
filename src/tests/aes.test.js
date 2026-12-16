import { describe, expect, it } from 'vitest';
import { decryptAes, encryptAes } from '../crypto/aes.js';

describe('AES (Advanced Encryption Standard)', () => {
  it('matches Stallings Table 6.4 AES-128 test vector', () => {
    const pt = '0123456789abcdeffedcba9876543210';
    const key = '0f1571c947d9e8590cb7add6af7f6798';
    const expectedCt = 'ff0b844a0853bf7c6934ab4364148fb9';

    const enc = encryptAes(pt, key, { keyBits: 128, inputFormat: 'hex', keyFormat: 'hex' });
    expect(enc.roundsCount).toBe(10);
    expect(enc.resultHex).toBe(expectedCt);

    const dec = decryptAes(expectedCt, key, { keyBits: 128, outputFormat: 'hex', keyFormat: 'hex' });
    expect(dec.resultHex).toBe(pt);
  });

  it('matches Stallings Table 6.5 avalanche plaintext vector', () => {
    const pt2 = '0023456789abcdeffedcba9876543210';
    const key = '0f1571c947d9e8590cb7add6af7f6798';
    const expectedCt2 = '612b89398d0600cde116227ce72433f0';

    const enc = encryptAes(pt2, key, { keyBits: 128, inputFormat: 'hex', keyFormat: 'hex' });
    expect(enc.resultHex).toBe(expectedCt2);
  });

  it('encrypts and decrypts cleanly with AES-192 (12 rounds) and AES-256 (14 rounds)', () => {
    const message = 'AES multi-block UTF-8 message for 192 & 256-bit verification!';

    const key192 = '000102030405060708090a0b0c0d0e0f1011121314151617';
    const enc192 = encryptAes(message, key192, { keyBits: 192, inputFormat: 'text', keyFormat: 'hex' });
    expect(enc192.roundsCount).toBe(12);
    const dec192 = decryptAes(enc192.resultHex, key192, { keyBits: 192, outputFormat: 'text', keyFormat: 'hex' });
    expect(dec192.resultText).toBe(message);

    const key256 = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
    const enc256 = encryptAes(message, key256, { keyBits: 256, inputFormat: 'text', keyFormat: 'hex' });
    expect(enc256.roundsCount).toBe(14);
    const dec256 = decryptAes(enc256.resultHex, key256, { keyBits: 256, outputFormat: 'text', keyFormat: 'hex' });
    expect(dec256.resultText).toBe(message);
  });

  it('rejects invalid key sizes, non-block hex inputs, and empty inputs', () => {
    expect(() =>
      encryptAes('0123456789abcdeffedcba9876543210', '0f1571', {
        keyBits: 128,
        inputFormat: 'hex',
        keyFormat: 'hex',
      })
    ).toThrow();
    expect(() =>
      encryptAes('012345', '0f1571c947d9e8590cb7add6af7f6798', {
        keyBits: 128,
        inputFormat: 'hex',
        keyFormat: 'hex',
      })
    ).toThrow();
    expect(() =>
      encryptAes('', '0f1571c947d9e8590cb7add6af7f6798', {
        keyBits: 128,
        inputFormat: 'hex',
        keyFormat: 'hex',
      })
    ).toThrow();
  });
});
