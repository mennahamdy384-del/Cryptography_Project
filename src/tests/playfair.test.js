import { describe, expect, it } from 'vitest';
import {
  buildPlayfairMatrix,
  decryptPlayfair,
  encryptPlayfair,
  preparePlayfairDigraphs,
} from '../crypto/playfair.js';

describe('Playfair Cipher', () => {
  it('builds the exact 5x5 MONARCHY matrix from the lecture slides', () => {
    const { grid } = buildPlayfairMatrix('MONARCHY');
    expect(grid).toEqual([
      ['M', 'O', 'N', 'A', 'R'],
      ['C', 'H', 'Y', 'B', 'D'],
      ['E', 'F', 'G', 'I', 'K'],
      ['L', 'P', 'Q', 'S', 'T'],
      ['U', 'V', 'W', 'X', 'Z'],
    ]);
  });

  it('preprocesses ATTACK NOW and BALLOON according to the 3 ingestion rules', () => {
    expect(preparePlayfairDigraphs('ATTACK NOW').pairs).toEqual(['AT', 'TA', 'CK', 'NO', 'WX']);
    expect(preparePlayfairDigraphs('BALLOON').pairs).toEqual(['BA', 'LX', 'LO', 'ON']);
    expect(preparePlayfairDigraphs('X').pairs).toEqual(['XZ']);
    expect(preparePlayfairDigraphs('XX').pairs).toEqual(['XZ', 'XZ']);
  });

  it('encrypts and decrypts BALLOON with key MONARCHY matching the walkthrough', () => {
    const enc = encryptPlayfair('BALLOON', 'MONARCHY');
    expect(enc.groupedResult).toBe('IB SU PM NA');
    expect(enc.result).toBe('IBSUPMNA');

    const dec = decryptPlayfair('IB SU PM NA', 'MONARCHY');
    expect(dec.groupedResult).toBe('BA LX LO ON');
  });

  it('rejects invalid inputs and odd-length ciphertext', () => {
    expect(() => encryptPlayfair('', 'MONARCHY')).toThrow();
    expect(() => encryptPlayfair('HELLO', '12345')).toThrow();
    expect(() => decryptPlayfair('ABC', 'MONARCHY')).toThrow();
  });
});
