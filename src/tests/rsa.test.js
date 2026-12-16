import { describe, expect, it } from 'vitest';
import {
  decryptRsaInteger,
  decryptRsaText,
  encryptRsaInteger,
  encryptRsaText,
  generateRsaKeys,
} from '../crypto/rsa.js';

describe('RSA (BigInt Educational Implementation)', () => {
  it('matches Worked Example 1 from the RSA lecture notes (p=3, q=11, e=3, M=4)', () => {
    const keys = generateRsaKeys('3', '11', '3');
    expect(keys.n).toBe('33');
    expect(keys.phi).toBe('20');
    expect(keys.d).toBe('7');

    const enc = encryptRsaInteger('4', keys.e, keys.n);
    expect(enc.c).toBe('31');

    const dec = decryptRsaInteger(enc.c, keys.d, keys.n);
    expect(dec.m).toBe('4');
  });

  it('matches Worked Example 2 from the RSA lecture notes (p=5, q=13, e=5, M=7)', () => {
    const keys = generateRsaKeys('5', '13', '5');
    expect(keys.n).toBe('65');
    expect(keys.phi).toBe('48');
    expect(keys.d).toBe('29');

    const enc = encryptRsaInteger('7', keys.e, keys.n);
    expect(enc.c).toBe('37');

    const dec = decryptRsaInteger(enc.c, keys.d, keys.n);
    expect(dec.m).toBe('7');
  });

  it('supports large BigInt primes and UTF-8 text mode when n > 255', () => {
    const keys = generateRsaKeys('1000003', '1000033', '65537');
    expect(BigInt(keys.n)).toBe(1000036000099n);

    const enc = encryptRsaText('RSA OK!', keys.e, keys.n);
    const dec = decryptRsaText(enc.result, keys.d, keys.n);
    expect(dec.result).toBe('RSA OK!');
  });

  it('rejects non-primes, equal primes, non-coprime e, and out-of-range messages', () => {
    expect(() => generateRsaKeys('4', '11', '3')).toThrow();
    expect(() => generateRsaKeys('11', '11', '3')).toThrow();
    expect(() => generateRsaKeys('3', '11', '2')).toThrow(); // gcd(2, 20) = 2
    expect(() => encryptRsaInteger('33', '3', '33')).toThrow(); // M must be < n
    expect(() => encryptRsaInteger('-1', '3', '33')).toThrow();
  });
});
