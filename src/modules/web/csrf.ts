import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const CSRF_COOKIE_NAME = 'sso_csrf';
export const CSRF_FIELD_NAME = '_csrf';

const TOKEN_BYTES = 16;
const SIGNATURE_BYTES = 32;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

function signToken(key: Buffer, token: string): string {
  return createHmac('sha256', key).update(token, 'utf8').digest('base64url');
}

function parseVerifiedCookie(key: Buffer, cookieValue: string): string | null {
  const parts = cookieValue.split('.');
  if (parts.length !== 2) return null;
  const [token, signature] = parts;
  if (!token || !signature) return null;
  if (!BASE64URL_PATTERN.test(token) || !BASE64URL_PATTERN.test(signature)) return null;
  if (Buffer.from(token, 'base64url').length !== TOKEN_BYTES) return null;
  if (Buffer.from(signature, 'base64url').length !== SIGNATURE_BYTES) return null;

  const expected = signToken(key, token);
  const expectedBuffer = Buffer.from(expected, 'utf8');
  const actualBuffer = Buffer.from(signature, 'utf8');
  if (expectedBuffer.length !== actualBuffer.length) return null;
  if (!timingSafeEqual(expectedBuffer, actualBuffer)) return null;
  return token;
}

/**
 * Issues a CSRF token and its signed cookie value. When an existing valid cookie is provided
 * the token/cookie pair is reused; invalid cookies are replaced with a fresh pair.
 */
export function createCsrf(
  key: Buffer,
  cookieValue?: string,
): { token: string; cookie: string } {
  if (typeof cookieValue === 'string' && cookieValue.length > 0) {
    const existingToken = parseVerifiedCookie(key, cookieValue);
    if (existingToken !== null) {
      return { token: existingToken, cookie: cookieValue };
    }
  }

  const token = randomBytes(TOKEN_BYTES).toString('base64url');
  const cookie = `${token}.${signToken(key, token)}`;
  return { token, cookie };
}

/**
 * Verifies a double-submit CSRF pair: the cookie must carry a valid HMAC signature, and the
 * form field must equal the signed token using a constant-time comparison.
 */
export function verifyCsrf(
  key: Buffer,
  cookieValue: string | undefined,
  fieldValue: string | undefined,
): boolean {
  if (typeof cookieValue !== 'string' || cookieValue.length === 0) return false;
  if (typeof fieldValue !== 'string' || fieldValue.length === 0) return false;

  const token = parseVerifiedCookie(key, cookieValue);
  if (token === null) return false;

  const expected = Buffer.from(token, 'utf8');
  const actual = Buffer.from(fieldValue, 'utf8');
  if (expected.length !== actual.length) return false;
  return timingSafeEqual(expected, actual);
}
