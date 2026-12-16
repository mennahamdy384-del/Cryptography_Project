import { describe, expect, it } from 'vitest';
import { decryptDes, encryptDes } from '../crypto/des.js';

describe('DES (Data Encryption Standard)', () => {
  const slideKey = '0f1571c947d9e859';

  it('matches Stallings Table 4.2 DES example vector', () => {
    const enc = encryptDes('02468aceeca86420', slideKey, {
      inputFormat: 'hex',
      keyFormat: 'hex',
    });

    expect(enc.blockTraces[0].ipLeftHex).toBe('5a005a00');
    expect(enc.blockTraces[0].ipRightHex).toBe('3cf03c0f');
    expect(enc.subkeys[0].hexSixBitGroups).toBe('1e030f03080d2930');
    expect(enc.resultHex).toBe('da02ce3a89ecac3b');

    const dec = decryptDes('da02ce3a89ecac3b', slideKey, {
      outputFormat: 'hex',
      keyFormat: 'hex',
    });
    expect(dec.resultHex).toBe('02468aceeca86420');
  });

  it('matches Stallings Table 4.3 avalanche plaintext vector', () => {
    const enc = encryptDes('12468aceeca86420', slideKey, {
      inputFormat: 'hex',
      keyFormat: 'hex',
    });
    expect(enc.resultHex).toBe('057cde97d7683f2a');
  });

  it('round-trips UTF-8 text with explicit PKCS#7 padding', () => {
    const message = 'University Cryptography Lab — DES Test!';
    const enc = encryptDes(message, 'Secret8!', {
      inputFormat: 'text',
      keyFormat: 'text',
    });
    const dec = decryptDes(enc.resultHex, 'Secret8!', {
      outputFormat: 'text',
      keyFormat: 'text',
    });
    expect(dec.resultText).toBe(message);
  });

  it('rejects invalid key lengths, non-block hex inputs, and empty values', () => {
    expect(() => encryptDes('02468aceeca86420', '0f1571', { inputFormat: 'hex', keyFormat: 'hex' })).toThrow();
    expect(() => encryptDes('02468ace', slideKey, { inputFormat: 'hex', keyFormat: 'hex' })).toThrow();
    expect(() => encryptDes('', slideKey, { inputFormat: 'hex', keyFormat: 'hex' })).toThrow();
    expect(() => encryptDes('02468aceeca86420', 'short', { inputFormat: 'hex', keyFormat: 'text' })).toThrow();
  });
});
