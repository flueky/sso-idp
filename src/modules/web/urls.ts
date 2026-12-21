/**
 * Public URL helpers. All links are derived from the configured issuer, never from a request
 * Host header. One-time tokens are the only sensitive values allowed in URLs.
 */
export function buildActivationUrl(issuer: string, token: string): string {
  return `${issuer}/activate/${encodeURIComponent(token)}`;
}

export function buildUserResetUrl(issuer: string, token: string): string {
  return `${issuer}/reset-password/${token}`;
}

export function buildAdminActivationUrl(issuer: string, token: string): string {
  return `${issuer}/admin/activate/${token}`;
}

export function buildAdminResetUrl(issuer: string, token: string): string {
  return `${issuer}/admin/reset-password/${token}`;
}
