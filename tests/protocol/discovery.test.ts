import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

describe('OIDC discovery and JWKS', () => {
  let pool: Pool;
  const openApps: FastifyInstance[] = [];

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
  });

  afterEach(async () => {
    await Promise.all(openApps.splice(0).map((app) => app.close()));
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  const withApp = async (): Promise<TestAppContext> => {
    const ctx = await createTestApp(pool);
    openApps.push(ctx.app);
    return ctx;
  };

  it('advertises only P0 capabilities and extends discovery with userinfo_endpoint', async () => {
    const ctx = await withApp();
    const issuer = ctx.config.issuer;
    const res = await ctx.app.inject({
      method: 'GET',
      url: '/.well-known/openid-configuration',
    });
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-type']).toMatch(/application\/json/);
    expect(res.headers['access-control-allow-origin']).toBe('*');
    const body = res.json() as Record<string, unknown>;

    expect(body.issuer).toBe(issuer);
    expect(body.authorization_endpoint).toBe(`${issuer}/oauth2/authorize`);
    expect(body.token_endpoint).toBe(`${issuer}/oauth2/token`);
    expect(body.userinfo_endpoint).toBe(`${issuer}/userinfo`);
    expect(body.jwks_uri).toBe(`${issuer}/.well-known/jwks.json`);
    expect(body.response_types_supported).toEqual(['code']);
    expect(body.grant_types_supported).toEqual(['authorization_code']);
    expect(body.code_challenge_methods_supported).toEqual(['S256']);
    expect(body.id_token_signing_alg_values_supported).toEqual(['RS256']);
    expect(body.subject_types_supported).toEqual(['public']);
    expect(body.scopes_supported).toEqual(['openid', 'profile', 'email']);
    expect(body.scopes_supported).not.toContain('offline_access');
    expect([...(body.token_endpoint_auth_methods_supported as string[])].sort()).toEqual(
      ['client_secret_basic', 'client_secret_post', 'none'].sort(),
    );
    expect(body.token_endpoint_auth_methods_supported).toHaveLength(3);
    expect(body.claims_supported).toEqual(
      expect.arrayContaining(['sub', 'name', 'email', 'email_verified']),
    );
    expect(body.response_modes_supported).not.toContain('jwt');

    for (const key of [
      'end_session_endpoint',
      'revocation_endpoint',
      'introspection_endpoint',
      'device_authorization_endpoint',
      'registration_endpoint',
      'pushed_authorization_request_endpoint',
      'backchannel_authentication_endpoint',
      'dpop_signing_alg_values_supported',
      'authorization_details_types_supported',
      'client_id_metadata_document_supported',
      'tls_client_certificate_bound_access_tokens',
      'backchannel_logout_supported',
      'challenge_endpoint',
    ]) {
      expect(body).not.toHaveProperty(key);
    }
    expect(body.claims_parameter_supported).not.toBe(true);
  });

  it('derives public endpoint URLs from the configured issuer even when Host headers are spoofed', async () => {
    const ctx = await withApp();
    const issuer = ctx.config.issuer;
    const res = await ctx.app.inject({
      method: 'GET',
      url: '/.well-known/openid-configuration',
      headers: {
        host: 'evil.example.com',
        'x-forwarded-host': 'evil.example.com',
        'x-forwarded-proto': 'http',
      },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json() as Record<string, unknown>;
    expect(body.issuer).toBe(issuer);
    expect(body.authorization_endpoint).toBe(`${issuer}/oauth2/authorize`);
    expect(body.token_endpoint).toBe(`${issuer}/oauth2/token`);
    expect(body.userinfo_endpoint).toBe(`${issuer}/userinfo`);
    expect(body.jwks_uri).toBe(`${issuer}/.well-known/jwks.json`);
    expect(res.body).not.toContain('evil.example.com');

    const assetRes = await ctx.app.inject({ method: 'GET', url: '/assets/app.css' });
    expect(assetRes.statusCode).toBe(200);
    expect(assetRes.headers['content-type']).toMatch(/text\/css/);
  });

  it('serves the public JWKS with active RSA signing key material only', async () => {
    const ctx = await withApp();
    const res = await ctx.app.inject({ method: 'GET', url: '/.well-known/jwks.json' });
    expect(res.statusCode).toBe(200);
    expect(res.headers['access-control-allow-origin']).toBe('*');
    const body = res.json() as { keys: Array<Record<string, unknown>> };
    expect(Array.isArray(body.keys)).toBe(true);
    expect(body.keys.length).toBeGreaterThanOrEqual(1);
    for (const key of body.keys) {
      expect(key.kty).toBe('RSA');
      expect(key.alg).toBe('RS256');
      expect(key.use).toBe('sig');
      expect(typeof key.kid).toBe('string');
      expect(typeof key.n).toBe('string');
      expect(key.e).toBe('AQAB');
      for (const privateField of ['d', 'p', 'q', 'dp', 'dq', 'qi']) {
        expect(key).not.toHaveProperty(privateField);
      }
    }
  });

  it('returns 404 for disabled P1 endpoints', async () => {
    const ctx = await withApp();
    for (const url of [
      '/oauth2/revoke',
      '/oauth2/introspect',
      '/oauth2/device_authorization',
    ]) {
      const getRes = await ctx.app.inject({ method: 'GET', url });
      expect(getRes.statusCode, `GET ${url}`).toBe(404);
      const postRes = await ctx.app.inject({ method: 'POST', url });
      expect(postRes.statusCode, `POST ${url}`).toBe(404);
    }
  });
});
