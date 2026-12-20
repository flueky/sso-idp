import { describe, expect, it } from 'vitest';
import {
  dummyVerifyPassword,
  hashPassword,
  validatePassword,
  verifyPassword,
} from '../../src/modules/accounts/password.js';

const defaultPolicy = { passwordMinLength: 12, passwordMaxLength: 128 };

describe('validatePassword', () => {
  it('returns non-empty errors for short and overly long passwords', () => {
    expect(validatePassword('short', defaultPolicy).length).toBeGreaterThan(0);
    expect(validatePassword('a'.repeat(129), defaultPolicy).length).toBeGreaterThan(0);
  });

  it('rejects passwords containing whitespace', () => {
    expect(validatePassword('correct horse battery', defaultPolicy).length).toBeGreaterThan(0);
    expect(validatePassword('correct\thorse-battery', defaultPolicy).length).toBeGreaterThan(0);
    expect(validatePassword('correct\nhorse-battery', defaultPolicy).length).toBeGreaterThan(0);
  });

  it('accepts passwords at the minimum and maximum length boundaries', () => {
    expect(validatePassword('abcdefghijkl', defaultPolicy)).toEqual([]);
    expect(validatePassword('a'.repeat(128), defaultPolicy)).toEqual([]);
    expect(validatePassword('S3cure!@#$%^&*()-_=+[]{}', defaultPolicy)).toEqual([]);
  });

  it('honors custom policy bounds and reports readable messages', () => {
    expect(validatePassword('abcdefghijkl', { passwordMinLength: 14, passwordMaxLength: 64 })).not
      .toEqual([]);
    expect(validatePassword('abcdefghijklmn', { passwordMinLength: 14, passwordMaxLength: 64 })).toEqual(
      [],
    );
    const errors = validatePassword('short', defaultPolicy);
    for (const error of errors) {
      expect(error.trim().length).toBeGreaterThan(0);
    }
  });
});

describe('password hashing', () => {
  it('hashes with Argon2id using the required parameters and verifies', async () => {
    const hash = await hashPassword('correct horse battery');
    expect(hash.startsWith('$argon2id$')).toBe(true);
    expect(hash).toContain('m=19456,t=2,p=1');
    await expect(verifyPassword(hash, 'correct horse battery')).resolves.toBe(true);
    await expect(verifyPassword(hash, 'wrong password')).resolves.toBe(false);
  });

  it('uses a random salt per hash', async () => {
    const first = await hashPassword('same password value');
    const second = await hashPassword('same password value');
    expect(first).not.toBe(second);
    await expect(verifyPassword(first, 'same password value')).resolves.toBe(true);
    await expect(verifyPassword(second, 'same password value')).resolves.toBe(true);
  });

  it('returns false for malformed hashes instead of throwing', async () => {
    await expect(verifyPassword('not-a-valid-hash', 'anything')).resolves.toBe(false);
  });

  it('dummyVerifyPassword resolves without throwing for any password', async () => {
    await expect(dummyVerifyPassword('any-password')).resolves.toBeUndefined();
    await expect(dummyVerifyPassword('')).resolves.toBeUndefined();
  });
});
