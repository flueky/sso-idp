import { describe, expect, it } from 'vitest';
import { InvalidEmailError, normalizeEmail } from '../../src/modules/accounts/users.js';

describe('normalizeEmail', () => {
  it('trims, applies NFKC, and lowercases the address', () => {
    expect(normalizeEmail('  Foo@EXAMPLE.com ')).toBe('foo@example.com');
    expect(normalizeEmail('\u3000Ａlice@Example.COM\u3000')).toBe('alice@example.com');
    expect(normalizeEmail('USER+tag@Sub.Example.COM')).toBe('user+tag@sub.example.com');
  });

  it('throws InvalidEmailError when the address is missing @', () => {
    expect(() => normalizeEmail('foo.example.com')).toThrow(InvalidEmailError);
    expect(() => normalizeEmail('foobar')).toThrow(InvalidEmailError);
    expect(() => normalizeEmail('')).toThrow(InvalidEmailError);
  });

  it('throws InvalidEmailError when the address contains whitespace', () => {
    expect(() => normalizeEmail('foo @example.com')).toThrow(InvalidEmailError);
    expect(() => normalizeEmail('foo@exa mple.com')).toThrow(InvalidEmailError);
    expect(() => normalizeEmail('foo\tbar@example.com')).toThrow(InvalidEmailError);
    expect(() => normalizeEmail('foo\nbar@example.com')).toThrow(InvalidEmailError);
  });

  it('throws InvalidEmailError for malformed local or domain parts', () => {
    expect(() => normalizeEmail('@example.com')).toThrow(InvalidEmailError);
    expect(() => normalizeEmail('foo@')).toThrow(InvalidEmailError);
    expect(() => normalizeEmail('a@b@example.com')).toThrow(InvalidEmailError);
    expect(() => normalizeEmail('foo@exa\u0000mple.com')).toThrow(InvalidEmailError);
  });
});
