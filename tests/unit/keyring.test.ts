import { describe, expect, it } from 'vitest';
import {
  decryptSecret,
  deriveKey,
  encryptSecret,
  type KeyLabel,
} from '../../src/modules/keys/keyring.js';

const masterKey = Buffer.alloc(32, 7);
const labels: KeyLabel[] = ['encryption', 'cookie-signing', 'csrf', 'token-pepper'];

describe('deriveKey', () => {
  it('derives a stable 32-byte key for the same master key and label', () => {
    const first = deriveKey(masterKey, 'encryption');
    const second = deriveKey(masterKey, 'encryption');
    expect(first).toBeInstanceOf(Buffer);
    expect(first).toHaveLength(32);
    expect(first.equals(second)).toBe(true);
  });

  it('derives different keys for different labels', () => {
    const keys = labels.map((label) => deriveKey(masterKey, label));
    for (const key of keys) {
      expect(key).toHaveLength(32);
    }
    for (let left = 0; left < keys.length; left += 1) {
      for (let right = left + 1; right < keys.length; right += 1) {
        expect(keys[left]?.equals(keys[right] ?? Buffer.alloc(0)), `${left} vs ${right}`).toBe(false);
      }
    }
  });

  it('derives different keys for different master keys', () => {
    const otherMasterKey = Buffer.alloc(32, 8);
    expect(
      deriveKey(masterKey, 'encryption').equals(deriveKey(otherMasterKey, 'encryption')),
    ).toBe(false);
  });
});

describe('encryptSecret/decryptSecret', () => {
  const key = deriveKey(masterKey, 'encryption');

  it('round-trips plaintext including unicode and empty strings', () => {
    for (const plaintext of ['super-secret-value', '中文密钥🔐', '', 'a'.repeat(1024)]) {
      const blob = encryptSecret(key, plaintext);
      expect(Buffer.isBuffer(blob)).toBe(true);
      expect(blob[0]).toBe(0x01);
      expect(decryptSecret(key, blob)).toBe(plaintext);
    }
  });

  it('encodes [0x01][12B nonce][16B tag][ciphertext] with a fresh nonce', () => {
    const plaintext = 'client-secret-value';
    const blob = encryptSecret(key, plaintext);
    expect(blob.length).toBe(1 + 12 + 16 + Buffer.byteLength(plaintext, 'utf8'));
    const second = encryptSecret(key, plaintext);
    expect(second.subarray(1, 13).equals(blob.subarray(1, 13))).toBe(false);
    expect(second.subarray(13).equals(blob.subarray(13))).toBe(false);
  });

  it('does not contain the plaintext substring', () => {
    const plaintext = 'never-visible-plaintext-marker';
    const blob = encryptSecret(key, plaintext);
    expect(blob.indexOf(Buffer.from(plaintext, 'utf8'))).toBe(-1);
    expect(blob.toString('latin1')).not.toContain(plaintext);
  });

  it('rejects any modified byte', () => {
    const blob = encryptSecret(key, 'tamper-detection-value');
    for (let index = 0; index < blob.length; index += 1) {
      const tampered = Buffer.from(blob);
      tampered[index] = (tampered[index] ?? 0) ^ 0xff;
      expect(() => decryptSecret(key, tampered), `byte ${index}`).toThrow();
    }
  });

  it('rejects the wrong key and invalid inputs', () => {
    const blob = encryptSecret(key, 'value');
    const wrongKey = deriveKey(Buffer.alloc(32, 9), 'encryption');
    expect(() => decryptSecret(wrongKey, blob)).toThrow();
    expect(() => decryptSecret(Buffer.alloc(16), blob)).toThrow();
    expect(() => decryptSecret(key, Buffer.from([0x01, 0x02]))).toThrow();
    expect(() => decryptSecret(key, Buffer.alloc(29))).toThrow();
    expect(() => encryptSecret(Buffer.alloc(31), 'value')).toThrow();
  });
});
