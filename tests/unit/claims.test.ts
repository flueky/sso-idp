import { describe, expect, it } from 'vitest';
import { buildUserClaims } from '../../src/modules/oidc/claims.js';

const user = {
  id: '11111111-1111-4111-8111-111111111111',
  displayName: 'Alice Example',
  email: 'alice@example.com',
  emailVerified: true,
};

describe('user claims mapping', () => {
  it('always includes sub and only adds claims for granted scopes', () => {
    expect(buildUserClaims(user, 'openid')).toEqual({ sub: user.id });
    expect(buildUserClaims(user, 'openid profile')).toEqual({
      sub: user.id,
      name: user.displayName,
    });
    expect(buildUserClaims(user, 'openid email')).toEqual({
      sub: user.id,
      email: user.email,
      email_verified: true,
    });
  });

  it('maps email_verified from the account flag', () => {
    expect(buildUserClaims({ ...user, emailVerified: false }, 'openid email')).toEqual({
      sub: user.id,
      email: user.email,
      email_verified: false,
    });
  });

  it('returns the full claim set for openid profile email and ignores unknown scopes', () => {
    expect(buildUserClaims(user, 'openid profile email extra')).toEqual({
      sub: user.id,
      name: 'Alice Example',
      email: 'alice@example.com',
      email_verified: true,
    });
    expect(buildUserClaims(user, 'email profile')).toEqual({
      sub: user.id,
      name: 'Alice Example',
      email: 'alice@example.com',
      email_verified: true,
    });
    expect(buildUserClaims(user, '')).toEqual({ sub: user.id });
  });
});
