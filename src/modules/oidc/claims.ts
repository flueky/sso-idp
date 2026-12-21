import type { User } from '../accounts/users.js';

export type UserClaimsSubject = Pick<
  User,
  'id' | 'displayName' | 'email' | 'emailVerified'
>;

/**
 * Builds the OpenID Connect claims for a user based on granted scopes. Always includes sub;
 * profile adds name; email adds email and email_verified.
 */
export function buildUserClaims(
  user: UserClaimsSubject,
  scope: string,
): Record<string, unknown> {
  const scopes = new Set(scope.split(/\s+/).filter((item) => item.length > 0));
  const claims: Record<string, unknown> = { sub: user.id };
  if (scopes.has('profile')) {
    claims.name = user.displayName;
  }
  if (scopes.has('email')) {
    claims.email = user.email;
    claims.email_verified = user.emailVerified;
  }
  return claims;
}

export function userinfoResource(issuer: string): string {
  return `${issuer}/resources/userinfo`;
}
