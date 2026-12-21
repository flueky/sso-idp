import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { activateAdminWithToken, bootstrapFirstAdmin } from '../../src/modules/admins/service.js';
import {
  activateUser,
  createUser,
  issueUserActivationToken,
} from '../../src/modules/accounts/users.js';
import { sanitizeMetadata, type AuditActor } from '../../src/modules/audit/service.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import {
  createInjectFetch,
  createPkce,
  parseLoginForm,
  seedClient,
  TestBrowser,
  type BrowserResponse,
} from '../helpers/oidc.js';

const BASE = 'https://idp.test';
const ADMIN_PASSWORD = 'Hardening-Admin-Password-123';
const USER_PASSWORD = 'Hardening-User-Password-123';
const systemActor: AuditActor = { type: 'system', id: null };

function csrfOf(html: string): string {
  const match = /name="_csrf"\s+value="([^"]+)"/.exec(html);
  if (!match) throw new Error('csrf field not found');
  return match[1]!;
}

function secretOf(html: string): string | undefined {
  return /<code class="secret">(sec_[A-Za-z0-9_-]+)<\/code>/.exec(html)?.[1];
}

function oauthClientIdOf(html: string): string | undefined {
  return /<dd class="client-id">(app_[A-Za-z0-9_-]+)<\/dd>/.exec(html)?.[1];
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

async function bootstrapActiveAdmin(pool: Pool): Promise<{ adminId: string; token: string }> {
  const issued = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);
  await activateAdminWithToken(pool, issued.token, ADMIN_PASSWORD, systemActor);
  return { adminId: issued.admin.id, token: issued.token };
}

async function loginAdmin(browser: TestBrowser): Promise<BrowserResponse> {
  const page = await browser.request(`${BASE}/admin/login`);
  expect(page.status).toBe(200);
  const form = parseLoginForm(page.body);
  return browser.postForm(new URL(form.action, BASE).href, {
    _csrf: form.csrf,
    email: 'root@example.com',
    password: ADMIN_PASSWORD,
  });
}

async function createActiveUser(pool: Pool, email: string): Promise<{ userId: string; token: string }> {
  const created = await createUser(pool, { email, displayName: 'Hardening User' }, systemActor);
  const issued = await issueUserActivationToken(pool, created.id, systemActor);
  await activateUser(pool, issued.token, USER_PASSWORD, systemActor);
  return { userId: created.id, token: issued.token };
}

async function loginPortal(browser: TestBrowser, email: string): Promise<BrowserResponse> {
  const page = await browser.request(`${BASE}/account/login`);
  expect(page.status).toBe(200);
  const form = parseLoginForm(page.body);
  return browser.postForm(new URL(form.action, BASE).href, {
    _csrf: form.csrf,
    email,
    password: USER_PASSWORD,
  });
}

function assertBaselineHeaders(response: BrowserResponse, expectHsts: boolean): void {
  expect(response.headers.get('x-content-type-options')).toBe('nosniff');
  expect(response.headers.get('x-frame-options')?.toLowerCase()).toBe('deny');
  expect(response.headers.get('referrer-policy')?.toLowerCase()).toBe('no-referrer');
  const csp = response.headers.get('content-security-policy') ?? '';
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).toContain("default-src 'self'");
  expect(csp.toLowerCase()).not.toContain('unsafe-inline');
  const hsts = response.headers.get('strict-transport-security');
  if (expectHsts) {
    expect(hsts).toMatch(/max-age=31536000/);
    expect(hsts).toContain('includeSubDomains');
  } else {
    expect(hsts).toBeNull();
  }
}

function cookieAttributes(header: string | null, name: string): string {
  if (header === null) throw new Error(`missing set-cookie for ${name}`);
  return header;
}

describe('P0 security hardening', () => {
  let pool: Pool;
  let ctx: TestAppContext;
  let browser: TestBrowser;
  const extraApps: FastifyInstance[] = [];

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    ctx = await createTestApp(pool);
    browser = new TestBrowser(createInjectFetch(ctx.app));
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await Promise.all(extraApps.splice(0).map((app) => app.close()));
    await ctx.app.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('applies baseline security headers to account, admin, health and OIDC responses', async () => {
    assertBaselineHeaders(await browser.request(`${BASE}/account/login`), true);
    assertBaselineHeaders(await browser.request(`${BASE}/admin/login`), true);
    assertBaselineHeaders(await browser.request(`${BASE}/health/live`), true);

    const created = await seedClient(pool, ctx.encryptionKey, {
      redirectUris: ['https://client.example.com/callback'],
    });
    const pkce = await createPkce();
    const authorizeUrl = new URL('/oauth2/authorize', BASE);
    authorizeUrl.search = new URLSearchParams({
      client_id: created.client.clientId,
      redirect_uri: created.redirectUri,
      response_type: 'code',
      scope: 'openid',
      state: randomUUID(),
      nonce: randomUUID(),
      code_challenge: pkce.codeChallenge,
      code_challenge_method: 'S256',
    }).toString();
    const authorize = await browser.request(authorizeUrl);
    expect(authorize.status).toBe(303);
    assertBaselineHeaders(authorize, true);
    const interaction = await browser.request(new URL(authorize.headers.get('location')!, BASE));
    expect(interaction.status).toBe(200);
    assertBaselineHeaders(interaction, true);
  });

  it('omits HSTS and Secure cookies in ALLOW_INSECURE_HTTP test mode', async () => {
    await bootstrapActiveAdmin(pool);
    await createActiveUser(pool, 'portal@example.com');
    const httpCtx = await createTestApp(pool, {
      ISSUER: 'http://idp.test',
      ALLOW_INSECURE_HTTP: true,
    });
    extraApps.push(httpCtx.app);
    const httpBrowser = new TestBrowser(createInjectFetch(httpCtx.app));
    const httpBase = 'http://idp.test';

    const loginPage = await httpBrowser.request(`${httpBase}/account/login`);
    assertBaselineHeaders(loginPage, false);
    expect(cookieAttributes(loginPage.headers.get('set-cookie'), 'sso_csrf')).not.toContain('Secure');

    const portal = await httpBrowser.request(`${httpBase}/account/login`);
    const portalForm = parseLoginForm(portal.body);
    const portalLogin = await httpBrowser.postForm(new URL(portalForm.action, httpBase).href, {
      _csrf: portalForm.csrf,
      email: 'portal@example.com',
      password: USER_PASSWORD,
    });
    expect(portalLogin.status).toBe(303);
    const portalCookie = portalLogin.headers
      .getSetCookie()
      .find((value) => value.startsWith('sso_portal_session='));
    expect(cookieAttributes(portalCookie ?? null, 'sso_portal_session')).not.toContain('Secure');

    const adminLogin = await loginAdmin(httpBrowser);
    expect(adminLogin.status).toBe(303);
    const adminCookie = adminLogin.headers
      .getSetCookie()
      .find((value) => value.startsWith('sso_admin_session='));
    expect(cookieAttributes(adminCookie ?? null, 'sso_admin_session')).not.toContain('Secure');
  });

  it('marks HTTPS cookies Secure with correct Path/HttpOnly/SameSite even with an uppercase issuer scheme', async () => {
    await bootstrapActiveAdmin(pool);
    await createActiveUser(pool, 'secure@example.com');
    const upperCtx = await createTestApp(pool, { ISSUER: 'HTTPS://idp.test' });
    extraApps.push(upperCtx.app);
    const upperBrowser = new TestBrowser(createInjectFetch(upperCtx.app));

    const page = await upperBrowser.request(`${BASE}/admin/login`);
    assertBaselineHeaders(page, true);
    const csrfCookie = cookieAttributes(page.headers.get('set-cookie'), 'sso_csrf');
    expect(csrfCookie).toContain('Path=/');
    expect(csrfCookie).toContain('HttpOnly');
    expect(csrfCookie).toContain('SameSite=Lax');
    expect(csrfCookie).toContain('Secure');

    const adminLogin = await loginAdmin(upperBrowser);
    expect(adminLogin.status).toBe(303);
    const adminCookie = cookieAttributes(
      adminLogin.headers.getSetCookie().find((value) => value.startsWith('sso_admin_session=')) ?? null,
      'sso_admin_session',
    );
    expect(adminCookie).toContain('Path=/admin');
    expect(adminCookie).toContain('HttpOnly');
    expect(adminCookie).toContain('SameSite=Lax');
    expect(adminCookie).toContain('Secure');

    const portalLogin = await loginPortal(upperBrowser, 'secure@example.com');
    expect(portalLogin.status).toBe(303);
    const portalCookie = cookieAttributes(
      portalLogin.headers.getSetCookie().find((value) => value.startsWith('sso_portal_session=')) ?? null,
      'sso_portal_session',
    );
    expect(portalCookie).toContain('Path=/account');
    expect(portalCookie).toContain('HttpOnly');
    expect(portalCookie).toContain('SameSite=Lax');
    expect(portalCookie).toContain('Secure');

    const created = await seedClient(pool, upperCtx.encryptionKey, {
      redirectUris: ['https://client.example.com/callback'],
    });
    const pkce = await createPkce();
    const authorizeUrl = new URL('/oauth2/authorize', BASE);
    authorizeUrl.search = new URLSearchParams({
      client_id: created.client.clientId,
      redirect_uri: created.redirectUri,
      response_type: 'code',
      scope: 'openid',
      state: randomUUID(),
      nonce: randomUUID(),
      code_challenge: pkce.codeChallenge,
      code_challenge_method: 'S256',
    }).toString();
    const authorize = await upperBrowser.request(authorizeUrl);
    expect(authorize.status).toBe(303);
    const providerCookies = upperBrowser.jar
      .list()
      .filter((cookie) => cookie.name.startsWith('_interaction'));
    expect(providerCookies.length).toBeGreaterThanOrEqual(1);
    for (const cookie of providerCookies) {
      expect(cookie.httpOnly).toBe(true);
      expect(cookie.sameSite).toBe('lax');
      expect(cookie.secure).toBe(true);
    }
  });

  it('enforces admin CSRF and isolates admin sessions from portal users and other hosts', async () => {
    await bootstrapActiveAdmin(pool);
    await createActiveUser(pool, 'normal@example.com');
    expect((await loginAdmin(browser)).status).toBe(303);

    const noCsrf = await browser.postForm(`${BASE}/admin/users`, {
      email: 'csrf-victim@example.com',
      displayName: 'Victim',
    });
    expect(noCsrf.status).toBe(403);
    expect(JSON.stringify(await listUsers(pool))).not.toContain('csrf-victim@example.com');

    const adminCookie = browser.jar.get('sso_admin_session');
    expect(adminCookie).toBeDefined();
    expect(browser.jar.headerFor(new URL(`${BASE}/account/sessions`))).not.toContain(
      'sso_admin_session',
    );

    const userBrowser = new TestBrowser(createInjectFetch(ctx.app));
    expect((await loginPortal(userBrowser, 'normal@example.com')).status).toBe(303);
    const denied = await userBrowser.request(`${BASE}/admin/users`);
    expect(denied.status).toBe(303);
    expect(denied.headers.get('location')).toBe('/admin/login');
    expect(userBrowser.jar.headerFor(new URL('https://evil.example/admin/users'))).toBeUndefined();
  });

  it('rejects an unregistered redirect URI without sending a Location to the attacker domain', async () => {
    const created = await seedClient(pool, ctx.encryptionKey, {
      redirectUris: ['https://client.example.com/callback'],
    });
    const pkce = await createPkce();
    const url = new URL('/oauth2/authorize', BASE);
    url.search = new URLSearchParams({
      client_id: created.client.clientId,
      redirect_uri: 'https://evil.example/callback',
      response_type: 'code',
      scope: 'openid',
      state: randomUUID(),
      nonce: randomUUID(),
      code_challenge: pkce.codeChallenge,
      code_challenge_method: 'S256',
    }).toString();
    const response = await browser.request(url);
    expect(response.status).toBe(400);
    expect(response.headers.get('location') ?? '').not.toContain('evil.example');
    expect(response.body).not.toContain('https://evil.example/callback');
  });

  it('advertises only P0 discovery capabilities and returns 404 for unimplemented P1 endpoints', async () => {
    const response = await ctx.app.inject({
      method: 'GET',
      url: '/.well-known/openid-configuration',
    });
    expect(response.statusCode).toBe(200);
    const doc = response.json() as Record<string, unknown>;
    expect(doc.grant_types_supported).toEqual(['authorization_code']);
    expect(doc.response_types_supported).toEqual(['code']);
    expect(doc.scopes_supported).not.toContain('offline_access');
    for (const key of [
      'end_session_endpoint',
      'revocation_endpoint',
      'introspection_endpoint',
      'device_authorization_endpoint',
      'registration_endpoint',
    ]) {
      expect(doc).not.toHaveProperty(key);
    }
    for (const url of [
      '/oauth2/revoke',
      '/oauth2/introspect',
      '/oauth2/device_authorization',
      '/oauth2/register',
      '/oauth2/logout',
    ]) {
      expect((await ctx.app.inject({ method: 'GET', url })).statusCode, `GET ${url}`).toBe(404);
      expect((await ctx.app.inject({ method: 'POST', url })).statusCode, `POST ${url}`).toBe(404);
    }
  });

  it('treats a web client without an active secret as invalid_client instead of a 500', async () => {
    const created = await seedClient(pool, ctx.encryptionKey, {
      clientType: 'web',
      redirectUris: ['https://client.example.com/callback'],
    });
    await pool.query(
      `UPDATE client_secrets SET status = 'revoked', revoked_at = now()
        WHERE client_id = $1 AND status = 'active'`,
      [created.client.id],
    );
    const response = await ctx.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code: 'nonexistent-code',
        client_id: created.client.clientId,
        client_secret: created.rawSecret ?? 'sec_missing',
        redirect_uri: created.redirectUri,
      }).toString(),
    });
    expect(response.statusCode).not.toBe(500);
    expect(response.statusCode).toBe(401);
    expect(response.json()).toMatchObject({ error: 'invalid_client' });
    expect(response.body).not.toMatch(/at\s+\/|SELECT\s|active client secret is missing/i);
  });

  it('returns generic error responses and redacts sensitive fields from pino and audit metadata', async () => {
    await bootstrapActiveAdmin(pool);
    expect((await loginAdmin(browser)).status).toBe(303);
    const badFilter = await browser.request(
      `${BASE}/admin/audit?from=2026-13-45T99%3A99&to=2026-13-46T99%3A99`,
    );
    expect(badFilter.status).toBe(400);
    expect(badFilter.body).not.toMatch(/at\s+\/|SELECT\s|RangeError|stack/i);
    expect(badFilter.headers.get('cache-control')).toBe('no-store');

    const lines: string[] = [];
    const redactCtx = await createTestApp(
      pool,
      { LOG_LEVEL: 'warn' },
      { logStream: { write: (chunk: string) => lines.push(chunk) } },
    );
    extraApps.push(redactCtx.app);
    const secrets = {
      password: 'HARDENING_REDACT_PASSWORD',
      client_secret: 'sec_HARDENING_REDACT_SECRET',
      authorization: 'Bearer HARDENING_REDACT_TOKEN',
      cookie: 'sso_admin_session=HARDENING_REDACT_COOKIE',
      code: 'HARDENING_REDACT_CODE',
    };
    redactCtx.app.log.warn(secrets, 'redaction probe');
    const output = lines.join('\n');
    expect(output).toContain('redaction probe');
    for (const value of Object.values(secrets)) {
      expect(output).not.toContain(value);
    }

    const sanitized = sanitizeMetadata({
      ...secrets,
      fingerprint: 'safe-fingerprint',
      details: { password: 'nested-password', reason: 'safe-reason' },
    });
    expect(sanitized).toEqual({ fingerprint: 'safe-fingerprint', details: { reason: 'safe-reason' } });
  });

  it('routes OIDC failure events through the pino logger instead of console.warn', async () => {
    const lines: string[] = [];
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const logCtx = await createTestApp(
      pool,
      { LOG_LEVEL: 'warn' },
      { logStream: { write: (chunk: string) => lines.push(chunk) } },
    );
    extraApps.push(logCtx.app);
    const secret = 'sec_HARDENING_OIDC_FAILURE';
    const emitter = logCtx.runtime.provider as unknown as {
      emit(event: string, ...args: unknown[]): boolean;
    };
    emitter.emit('grant.error', undefined, new Error(`boom ${secret}`));
    const output = lines.join('\n');
    expect(output).toContain('oidc operation failed');
    expect(output).toContain('"event":"grant.error"');
    expect(output).not.toContain(secret);
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it('shows a client secret only once and stores no raw secret or session token in the database', async () => {
    const admin = await bootstrapActiveAdmin(pool);
    const user = await createActiveUser(pool, 'lifecycle@example.com');
    expect((await loginAdmin(browser)).status).toBe(303);

    const form = await browser.request(`${BASE}/admin/clients/new`);
    expect(form.status).toBe(200);
    const created = await browser.postForm(`${BASE}/admin/clients`, {
      _csrf: csrfOf(form.body),
      name: 'Lifecycle Client',
      clientType: 'web',
      tokenEndpointAuthMethod: 'client_secret_basic',
      redirectUris: 'https://client.example.com/callback',
      scopes: 'openid,profile',
    });
    expect(created.status).toBe(200);
    expect(created.headers.get('cache-control')).toBe('no-store');
    const rawSecret = secretOf(created.body);
    const oauthClientId = oauthClientIdOf(created.body);
    expect(rawSecret).toMatch(/^sec_[A-Za-z0-9_-]+$/);
    expect(oauthClientId).toBeDefined();

    const stored = await pool.query<{ id: string; fingerprint: string }>(
      `SELECT c.id, s.fingerprint FROM clients c
         JOIN client_secrets s ON s.client_id = c.id AND s.status = 'active'
        WHERE c.client_id = $1`,
      [oauthClientId],
    );
    const clientDbId = stored.rows[0]!.id;
    expect(stored.rows[0]!.fingerprint).toBe(sha256Hex(rawSecret!).slice(0, 16));
    const detail = await browser.request(`${BASE}/admin/clients/${clientDbId}`);
    expect(detail.status).toBe(200);
    expect(detail.body).not.toContain(rawSecret!);

    const portalBrowser = new TestBrowser(createInjectFetch(ctx.app));
    expect((await loginPortal(portalBrowser, 'lifecycle@example.com')).status).toBe(303);
    const adminSessionToken = browser.jar.get('sso_admin_session')!;
    const portalSessionToken = portalBrowser.jar.get('sso_portal_session')!;
    const rawTokens = [
      admin.token,
      user.token,
      adminSessionToken,
      portalSessionToken,
      rawSecret!,
      ADMIN_PASSWORD,
      USER_PASSWORD,
    ];

    const tables = [
      'SELECT token_hash AS value FROM one_time_tokens',
      'SELECT token_hash AS value FROM admin_sessions',
      'SELECT token_hash AS value FROM portal_sessions',
      "SELECT encode(secret_ciphertext, 'base64') AS value FROM client_secrets",
    ];
    for (const sql of tables) {
      const rows = await pool.query<{ value: string }>(sql);
      const joined = rows.rows.map((row) => row.value).join('\n');
      for (const raw of rawTokens) {
        expect(joined, `${sql} leaked ${raw.slice(0, 8)}`).not.toContain(raw);
      }
      expect(joined).not.toContain('sec_');
    }
    const audit = await pool.query<{ metadata: unknown }>('SELECT metadata FROM audit_events');
    const auditText = JSON.stringify(audit.rows);
    for (const raw of rawTokens) {
      expect(auditText).not.toContain(raw);
    }
  });

  it('keeps test sources under strict typechecking', () => {
    const config = readFileSync(new URL('../../tsconfig.test.json', import.meta.url), 'utf8');
    const pkg = readFileSync(new URL('../../package.json', import.meta.url), 'utf8');
    expect(config).toContain('"tests/**/*.ts"');
    expect(pkg).toContain('tsc --noEmit -p tsconfig.test.json');
  });
});

async function listUsers(pool: Pool): Promise<Array<{ email: string }>> {
  const result = await pool.query<{ email: string }>('SELECT email FROM users');
  return result.rows;
}
