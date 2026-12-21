import { describe, expect, it } from 'vitest';
import {
  ClientValidationError,
  resolveTokenEndpointAuthMethod,
  validateAllowedScopes,
  validateRedirectUris,
  type ClientType,
} from '../../src/modules/clients/service.js';

describe('validateRedirectUris', () => {
  it('accepts absolute http/https URIs, trims entries, and removes duplicates in order', () => {
    expect(
      validateRedirectUris([
        ' https://app.example.com/callback ',
        'http://localhost:3000/callback',
        'https://app.example.com/callback',
        'http://localhost:3000/callback',
      ]),
    ).toEqual(['https://app.example.com/callback', 'http://localhost:3000/callback']);
  });

  it('rejects relative paths, non-http schemes, fragments, blank entries, and empty lists', () => {
    const invalidInputs: unknown[] = [
      [],
      [''],
      ['   '],
      ['/callback'],
      ['callback'],
      ['//app.example.com/callback'],
      ['javascript:alert(1)'],
      ['data:text/html,<script>alert(1)</script>'],
      ['ftp://app.example.com/callback'],
      ['https://app.example.com/callback#fragment'],
      ['https://app.example.com/callback#'],
      ['https://user:pass@app.example.com/callback'],
      ['https://app.example.com/callback with space'],
      'https://app.example.com/callback',
      [123],
      ['https://app.example.com/ok', '/relative'],
    ];

    for (const input of invalidInputs) {
      expect(() => validateRedirectUris(input), JSON.stringify(input)).toThrow(ClientValidationError);
    }
  });
});

describe('validateAllowedScopes', () => {
  it('accepts openid subsets and removes duplicates in order', () => {
    expect(validateAllowedScopes(['openid'])).toEqual(['openid']);
    expect(validateAllowedScopes(['openid', 'profile', 'profile', 'email'])).toEqual([
      'openid',
      'profile',
      'email',
    ]);
    expect(validateAllowedScopes(['profile', 'openid'])).toEqual(['profile', 'openid']);
  });

  it('rejects missing openid, unknown scopes, empty lists, and non-array input', () => {
    const invalidInputs: unknown[] = [
      [],
      ['profile', 'email'],
      ['openid', 'offline_access'],
      ['openid', 'admin'],
      ['OPENID'],
      ['openid', 42],
      'openid',
      null,
    ];

    for (const input of invalidInputs) {
      expect(() => validateAllowedScopes(input), JSON.stringify(input)).toThrow(
        ClientValidationError,
      );
    }
  });
});

describe('resolveTokenEndpointAuthMethod', () => {
  it('defaults web clients to client_secret_basic and allows client_secret_post', () => {
    expect(resolveTokenEndpointAuthMethod('web')).toBe('client_secret_basic');
    expect(resolveTokenEndpointAuthMethod('web', undefined)).toBe('client_secret_basic');
    expect(resolveTokenEndpointAuthMethod('web', 'client_secret_basic')).toBe(
      'client_secret_basic',
    );
    expect(resolveTokenEndpointAuthMethod('web', 'client_secret_post')).toBe(
      'client_secret_post',
    );
  });

  it('fixes spa and native clients to none and rejects client secrets', () => {
    for (const clientType of ['spa', 'native'] as const) {
      expect(resolveTokenEndpointAuthMethod(clientType)).toBe('none');
      expect(resolveTokenEndpointAuthMethod(clientType, 'none')).toBe('none');
      expect(() => resolveTokenEndpointAuthMethod(clientType, 'client_secret_basic')).toThrow(
        ClientValidationError,
      );
      expect(() => resolveTokenEndpointAuthMethod(clientType, 'client_secret_post')).toThrow(
        ClientValidationError,
      );
    }
  });

  it('rejects web clients using none and unsupported methods or client types', () => {
    expect(() => resolveTokenEndpointAuthMethod('web', 'none')).toThrow(ClientValidationError);
    expect(() => resolveTokenEndpointAuthMethod('web', 'client_secret_jwt')).toThrow(
      ClientValidationError,
    );
    expect(() => resolveTokenEndpointAuthMethod('machine' as ClientType)).toThrow(
      ClientValidationError,
    );
    expect(() => resolveTokenEndpointAuthMethod('spa', 'private_key_jwt')).toThrow(
      ClientValidationError,
    );
  });
});
