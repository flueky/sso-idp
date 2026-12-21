import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  activateAdminWithToken,
  bootstrapFirstAdmin,
  issueAdminPasswordResetToken,
} from '../../src/modules/admins/service.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { buildAdminActivationUrl, buildAdminResetUrl } from '../../src/modules/web/urls.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { createInjectFetch, parseLoginForm, TestBrowser, type BrowserResponse } from '../helpers/oidc.js';

const systemActor: AuditActor = { type: 'system', id: null };
const BASE = 'https://idp.test';
const ADMIN_PASSWORD = 'Admin-Password-123456';
const NEW_PASSWORD = 'Another-Admin-Password-789';

function csrfOf(html: string): string {
  const match = /name="_csrf"\s+value="([^"]+)"/.exec(html);
  if (!match) throw new Error('csrf field not found');
  return match[1]!;
}

async function bootstrapActiveAdmin(pool: Pool, email = 'root@example.com') {
  const issued = await bootstrapFirstAdmin(pool, email, systemActor);
  await activateAdminWithToken(pool, issued.token, ADMIN_PASSWORD, systemActor);
  return issued.admin;
}

async function loginAdmin(
  browser: TestBrowser,
  email: string,
  password: string,
): Promise<BrowserResponse> {
  const page = await browser.request(`${BASE}/admin/login`);
  expect(page.status).toBe(200);
  const form = parseLoginForm(page.body);
  return browser.postForm(new URL(form.action, BASE).href, {
    _csrf: form.csrf,
    email,
    password,
  });
}

describe('admin route registrar exports', () => {
  it('exports every admin route registrar', async () => {
    const auth = await import('../../src/modules/admin/auth.js');
    const guard = await import('../../src/modules/admin/session-guard.js');
    const users = await import('../../src/modules/admin/users.js');
    const groups = await import('../../src/modules/admin/groups.js');
    expect(typeof auth.registerAdminAuthRoutes).toBe('function');
    expect(typeof guard.registerAdminGuard).toBe('function');
    expect(typeof users.registerAdminUserRoutes).toBe('function');
    expect(typeof groups.registerAdminGroupRoutes).toBe('function');
  });
});

describe('admin console authentication', () => {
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

  it('renders the bootstrap activation page and activates the first admin', async () => {
    const issued = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);
    const url = buildAdminActivationUrl(BASE, issued.token);

    const page = await browser.request(url);
    expect(page.status).toBe(200);
    expect(page.body).toContain('name="_csrf"');
    expect(page.body).toContain('激活管理员账户');

    const activated = await browser.postForm(url, {
      _csrf: csrfOf(page.body),
      password: ADMIN_PASSWORD,
    });
    expect(activated.status).toBe(303);
    expect(activated.headers.get('location')).toBe('/admin/login?activated=1');

    const stored = await pool.query<{ status: string; password_hash: string | null }>(
      'SELECT status, password_hash FROM admin_users',
    );
    expect(stored.rows[0]?.status).toBe('active');
    expect(stored.rows[0]?.password_hash).not.toBeNull();
    const audit = await listAudit(pool, { eventType: 'admin.activated' });
    expect(audit.items).toHaveLength(1);
    expect(JSON.stringify(audit.items)).not.toContain(issued.token);
  });

  it('returns a unified 401 for bad credentials and sets a hardened cookie on success', async () => {
    await bootstrapActiveAdmin(pool);
    const page = await browser.request(`${BASE}/admin/login`);
    const form = parseLoginForm(page.body);
    const action = new URL(form.action, BASE).href;

    const wrong = await browser.postForm(action, {
      _csrf: form.csrf,
      email: 'root@example.com',
      password: 'Wrong-Password-1',
    });
    expect(wrong.status).toBe(401);
    expect(wrong.body).toContain('登录失败');
    expect(wrong.headers.getSetCookie().some((value) => value.startsWith('sso_admin_session='))).toBe(
      false,
    );

    const unknown = await browser.postForm(action, {
      _csrf: form.csrf,
      email: 'nobody@example.com',
      password: 'Wrong-Password-1',
    });
    expect(unknown.status).toBe(401);
    expect(unknown.body).toBe(wrong.body);

    const success = await browser.postForm(action, {
      _csrf: form.csrf,
      email: 'root@example.com',
      password: ADMIN_PASSWORD,
    });
    expect(success.status).toBe(303);
    expect(success.headers.get('location')).toBe('/admin/users');
    const cookie = success.headers
      .getSetCookie()
      .find((value) => value.startsWith('sso_admin_session='));
    expect(cookie).toBeDefined();
    expect(cookie).toContain('Path=/admin');
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('SameSite=Lax');
    expect(cookie).toContain('Secure');
  });

  it('redirects anonymous admin requests and sends an authenticated root to /admin/users', async () => {
    await bootstrapActiveAdmin(pool);
    const anonymous = await browser.request(`${BASE}/admin/users`);
    expect(anonymous.status).toBe(303);
    expect(anonymous.headers.get('location')).toBe('/admin/login');

    expect((await loginAdmin(browser, 'root@example.com', ADMIN_PASSWORD)).status).toBe(303);
    const root = await browser.request(`${BASE}/admin`);
    expect(root.status).toBe(303);
    expect(root.headers.get('location')).toBe('/admin/users');
    expect((await browser.request(`${BASE}/admin/users`)).status).toBe(200);
  });

  it('revokes the current session on logout and rejects the old cookie', async () => {
    const admin = await bootstrapActiveAdmin(pool);
    expect((await loginAdmin(browser, 'root@example.com', ADMIN_PASSWORD)).status).toBe(303);
    const rawToken = browser.jar.get('sso_admin_session')!;
    const page = await browser.request(`${BASE}/admin/users`);

    const logout = await browser.postForm(`${BASE}/admin/logout`, { _csrf: csrfOf(page.body) });
    expect(logout.status).toBe(303);
    expect(logout.headers.get('location')).toBe('/admin/login');
    const clearing = logout.headers
      .getSetCookie()
      .find((value) => value.startsWith('sso_admin_session='));
    expect(clearing).toContain('Path=/admin');
    expect(clearing).toContain('Max-Age=0');

    const replay = await ctx.app.inject({
      method: 'GET',
      url: '/admin/users',
      headers: { cookie: `sso_admin_session=${rawToken}` },
    });
    expect(replay.statusCode).toBe(303);
    expect(replay.headers.location).toBe('/admin/login');

    const audit = await listAudit(pool, { eventType: 'admin.session.revoked' });
    expect(audit.items.some((item) => item.actorId === admin.id)).toBe(true);
    expect(JSON.stringify(audit.items)).not.toContain(rawToken);
  });

  it('returns 403 for admin POSTs without a valid CSRF token', async () => {
    await bootstrapActiveAdmin(pool);
    const noCsrfLogin = await browser.postForm(`${BASE}/admin/login`, {
      email: 'root@example.com',
      password: ADMIN_PASSWORD,
    });
    expect(noCsrfLogin.status).toBe(403);

    expect((await loginAdmin(browser, 'root@example.com', ADMIN_PASSWORD)).status).toBe(303);
    const noCsrf = await browser.postForm(`${BASE}/admin/users`, {
      email: 'csrf@example.com',
      displayName: 'CSRF',
    });
    expect(noCsrf.status).toBe(403);
    const stored = await pool.query('SELECT 1 FROM users');
    expect(stored.rows).toHaveLength(0);
  });

  it('resets an admin password via token and revokes all admin sessions', async () => {
    const admin = await bootstrapActiveAdmin(pool);
    expect((await loginAdmin(browser, 'root@example.com', ADMIN_PASSWORD)).status).toBe(303);
    const originalToken = browser.jar.get('sso_admin_session')!;

    const issued = await issueAdminPasswordResetToken(pool, admin.id, systemActor);
    const url = buildAdminResetUrl(BASE, issued.token);
    const page = await browser.request(url);
    expect(page.status).toBe(200);
    const reset = await browser.postForm(url, {
      _csrf: csrfOf(page.body),
      password: NEW_PASSWORD,
    });
    expect(reset.status).toBe(303);
    expect(reset.headers.get('location')).toBe('/admin/login?reset=1');

    const replay = await ctx.app.inject({
      method: 'GET',
      url: '/admin/users',
      headers: { cookie: `sso_admin_session=${originalToken}` },
    });
    expect(replay.statusCode).toBe(303);
    expect((await loginAdmin(browser, 'root@example.com', NEW_PASSWORD)).status).toBe(303);
    expect(JSON.stringify(await listAudit(pool, { eventType: 'admin.password_reset' }))).not.toContain(
      issued.token,
    );
  });

  it('marks admin cookies Secure for an uppercase HTTPS issuer scheme', async () => {
    const upperCtx = await createTestApp(pool, { ISSUER: 'HTTPS://idp.test' });
    try {
      await bootstrapActiveAdmin(pool);
      const upper = new TestBrowser(createInjectFetch(upperCtx.app));
      const page = await upper.request(`${BASE}/admin/login`);
      expect(
        page.headers.getSetCookie().find((value) => value.startsWith('sso_csrf=')),
      ).toContain('Secure');
      const form = parseLoginForm(page.body);
      const login = await upper.postForm(new URL(form.action, BASE).href, {
        _csrf: form.csrf,
        email: 'root@example.com',
        password: ADMIN_PASSWORD,
      });
      expect(login.status).toBe(303);
      expect(
        login
          .headers.getSetCookie()
          .find((value) => value.startsWith('sso_admin_session=')),
      ).toContain('Secure');
    } finally {
      await upperCtx.app.close();
    }
  });
});
