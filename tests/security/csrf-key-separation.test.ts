import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { deriveKey } from '../../src/modules/keys/keyring.js';
import { createCsrf, verifyCsrf } from '../../src/modules/web/csrf.js';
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

function csrfCookie(response: BrowserResponse): string {
  const value = response.headers
    .getSetCookie()
    .find((header) => header.startsWith('sso_csrf='));
  if (!value) throw new Error('sso_csrf cookie not found');
  return value.slice(0, value.indexOf(';')).slice('sso_csrf='.length);
}

describe('CSRF key separation', () => {
  let pool: Pool;
  let ctx: TestAppContext;
  let browser: TestBrowser;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    ctx = await createTestApp(pool);
    browser = new TestBrowser(createInjectFetch(ctx.app));
  });

  afterEach(async () => {
    await ctx.app.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('derives a csrf key distinct from the OIDC cookie-signing key', () => {
    const csrfKey = deriveKey(ctx.config.appMasterKey, 'csrf');
    const cookieSigningKey = deriveKey(ctx.config.appMasterKey, 'cookie-signing');
    expect(csrfKey).toHaveLength(32);
    expect(csrfKey.equals(cookieSigningKey)).toBe(false);
  });

  it('rejects a CSRF cookie signed with the cookie-signing key', () => {
    const csrfKey = deriveKey(ctx.config.appMasterKey, 'csrf');
    const cookieSigningKey = deriveKey(ctx.config.appMasterKey, 'cookie-signing');
    const issued = createCsrf(csrfKey);
    expect(verifyCsrf(csrfKey, issued.cookie, issued.token)).toBe(true);
    expect(verifyCsrf(cookieSigningKey, issued.cookie, issued.token)).toBe(false);
  });

  async function assertPageCsrfUsesDedicatedKey(response: BrowserResponse): Promise<void> {
    expect(response.status).toBe(200);
    const cookie = csrfCookie(response);
    const token = parseLoginForm(response.body).csrf;
    const csrfKey = deriveKey(ctx.config.appMasterKey, 'csrf');
    const cookieSigningKey = deriveKey(ctx.config.appMasterKey, 'cookie-signing');
    expect(verifyCsrf(csrfKey, cookie, token)).toBe(true);
    expect(verifyCsrf(cookieSigningKey, cookie, token)).toBe(false);
  }

  it('signs the admin login page CSRF token with the dedicated csrf key', async () => {
    await assertPageCsrfUsesDedicatedKey(await browser.request(`${BASE}/admin/login`));
  });

  it('signs the account login page CSRF token with the dedicated csrf key', async () => {
    await assertPageCsrfUsesDedicatedKey(await browser.request(`${BASE}/account/login`));
  });

  it('signs the OIDC interaction login CSRF token with the dedicated csrf key', async () => {
    const client = await seedClient(pool, ctx.encryptionKey, {
      redirectUris: ['https://client.example.com/callback'],
    });
    const pkce = await createPkce();
    const authorizeUrl = new URL('/oauth2/authorize', BASE);
    authorizeUrl.search = new URLSearchParams({
      client_id: client.client.clientId,
      redirect_uri: client.redirectUri,
      response_type: 'code',
      scope: 'openid',
      state: randomUUID(),
      nonce: randomUUID(),
      code_challenge: pkce.codeChallenge,
      code_challenge_method: 'S256',
    }).toString();
    const authorize = await browser.request(authorizeUrl);
    expect(authorize.status).toBe(303);
    const interaction = await browser.request(new URL(authorize.headers.get('location')!, BASE));
    await assertPageCsrfUsesDedicatedKey(interaction);
  });
});
