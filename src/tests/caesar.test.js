import { describe, expect, it } from 'vitest';
import { bruteForceCaesar, decryptCaesar, encryptCaesar } from '../crypto/caesar.js';

describe('Caesar Cipher', () => {
  it('encrypts and decrypts the lecture example (K = 3)', () => {
    const plain = 'meet me after the toga party';
    const enc = encryptCaesar(plain, 3);
    expect(enc.result).toBe('phhw ph diwhu wkh wrjd sduwb');

    const upperEnc = encryptCaesar(plain.toUpperCase(), 3);
    expect(upperEnc.result).toBe('PHHW PH DIWHU WKH WRJD SDUWB');

    const dec = decryptCaesar(upperEnc.result, 3);
    expect(dec.result).toBe('MEET ME AFTER THE TOGA PARTY');
  });

  it('preserves mixed case, spaces, digits, and punctuation', () => {
    const msg = 'Attack at Dawn! Meet @ 08:30.';
    const enc = encryptCaesar(msg, 13);
    const dec = decryptCaesar(enc.result, 13);
    expect(dec.result).toBe(msg);
  });

  it('produces all 25 shifts in bruteForceCaesar including original plaintext', () => {
    const candidates = bruteForceCaesar('PHHW PH DIWHU WKH WRJD SDUWB');
    expect(candidates).toHaveLength(25);
    expect(candidates.find((c) => c.key === 3)?.plaintext).toBe('MEET ME AFTER THE TOGA PARTY');
  });

  it('rejects empty inputs and out-of-range keys', () => {
    expect(() => encryptCaesar('', 3)).toThrow();
    expect(() => encryptCaesar('   ', 3)).toThrow();
    expect(() => encryptCaesar('HELLO', 0)).toThrow();
    expect(() => encryptCaesar('HELLO', 26)).toThrow();
    expect(() => encryptCaesar('HELLO', -5)).toThrow();
    expect(() => encryptCaesar('HELLO', 3.5)).toThrow();
  });
});
