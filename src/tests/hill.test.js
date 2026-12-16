import { describe, expect, it } from 'vitest';
import { analyzeHillKey, decryptHill, encryptHill } from '../crypto/hill.js';

describe('Hill Cipher', () => {
  const lectureKey2x2 = [
    [9, 4],
    [5, 7],
  ];

  const key3x3 = [
    [6, 24, 1],
    [13, 16, 10],
    [20, 17, 15],
  ];

  it('computes determinant, inverse determinant, and K^-1 matching the 2x2 lecture example', () => {
    const analysis = analyzeHillKey(lectureKey2x2);
    expect(analysis.isInvertible).toBe(true);
    expect(analysis.determinantMod26).toBe(17);
    expect(analysis.detInverse).toBe(23);
    expect(analysis.inverseMatrix).toEqual([
      [5, 12],
      [15, 25],
    ]);
  });

  it('encrypts ACT -> IODW and decrypts IODW -> ACTX', () => {
    const enc = encryptHill('ACT', lectureKey2x2);
    expect(enc.paddedInput).toBe('ACTX');
    expect(enc.result).toBe('IODW');

    const dec = decryptHill('IODW', lectureKey2x2);
    expect(dec.result).toBe('ACTX');
  });

  it('encrypts and decrypts using a 3x3 invertible matrix', () => {
    const enc = encryptHill('ACT', key3x3);
    expect(enc.result).toBe('POH');

    const dec = decryptHill('POH', key3x3);
    expect(dec.result).toBe('ACT');
  });

  it('rejects non-invertible matrices and invalid ciphertext lengths', () => {
    expect(analyzeHillKey([[2, 4], [1, 2]]).isInvertible).toBe(false);
    expect(analyzeHillKey([[2, 1], [0, 3]]).isInvertible).toBe(false);
    expect(analyzeHillKey([[13, 0], [0, 1]]).isInvertible).toBe(false);
    expect(() => encryptHill('ACT', [[2, 4], [1, 2]])).toThrow();
    expect(() => decryptHill('ABC', lectureKey2x2)).toThrow();
    expect(() => encryptHill('', lectureKey2x2)).toThrow();
  });
});
