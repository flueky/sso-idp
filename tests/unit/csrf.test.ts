import { describe, expect, it } from 'vitest';
import { createCsrf, verifyCsrf } from '../../src/modules/web/csrf.js';

const key = Buffer.alloc(32, 11);

describe('CSRF token signing and verification', () => {
  it('issues a 16-byte base64url token with a signed cookie and verifies the pair', () => {
    const issued = createCsrf(key);
    expect(issued.token).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(Buffer.from(issued.token, 'base64url')).toHaveLength(16);
    expect(issued.cookie.startsWith(`${issued.token}.`)).toBe(true);
    expect(verifyCsrf(key, issued.cookie, issued.token)).toBe(true);
  });

  it('reuses a valid signed cookie when issuing again and rotates invalid cookies', () => {
    const first = createCsrf(key);
    const second = createCsrf(key, first.cookie);
    expect(second).toEqual(first);

    const tampered = createCsrf(key, `${first.cookie}tamper`);
    expect(tampered.token).not.toBe(first.token);
    expect(verifyCsrf(key, tampered.cookie, tampered.token)).toBe(true);
  });

  it('rejects missing values, malformed cookies, and mismatched pairs', () => {
    const issued = createCsrf(key);
    expect(verifyCsrf(key, undefined, issued.token)).toBe(false);
    expect(verifyCsrf(key, issued.cookie, undefined)).toBe(false);
    expect(verifyCsrf(key, undefined, undefined)).toBe(false);
    expect(verifyCsrf(key, '', '')).toBe(false);
    expect(verifyCsrf(key, 'not-a-cookie', issued.token)).toBe(false);
    expect(verifyCsrf(key, issued.cookie, `${issued.token}x`)).toBe(false);
    expect(verifyCsrf(key, issued.cookie, createCsrf(key).token)).toBe(false);
    expect(verifyCsrf(key, issued.cookie, issued.cookie)).toBe(false);
  });

  it('rejects tampered tokens and tampered signatures', () => {
    const issued = createCsrf(key);
    const [token, signature] = issued.cookie.split('.');
    expect(token).toBeDefined();
    expect(signature).toBeDefined();

    const flippedToken = `${token!.startsWith('A') ? 'B' : 'A'}${token!.slice(1)}`;
    expect(verifyCsrf(key, `${flippedToken}.${signature}`, issued.token)).toBe(false);
    expect(verifyCsrf(key, `${flippedToken}.${signature}`, flippedToken)).toBe(false);

    const flippedSignature = `${signature!.startsWith('A') ? 'B' : 'A'}${signature!.slice(1)}`;
    expect(verifyCsrf(key, `${token}.${flippedSignature}`, issued.token)).toBe(false);
    expect(verifyCsrf(key, `${token}.${signature}!`, issued.token)).toBe(false);
    expect(verifyCsrf(key, `${token}.${signature}.extra`, issued.token)).toBe(false);
  });

  it('rejects cookies signed with a different key', () => {
    const otherKey = Buffer.alloc(32, 12);
    const issued = createCsrf(key);
    expect(verifyCsrf(otherKey, issued.cookie, issued.token)).toBe(false);
  });
});
