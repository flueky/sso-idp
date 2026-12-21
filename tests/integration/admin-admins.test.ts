import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  activateAdminWithToken,
  bootstrapFirstAdmin,
  createAdminUser,
  getAdminById,
  type AdminUser,
} from '../../src/modules/admins/service.js';
import { getAdminSession } from '../../src/modules/admins/sessions.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { buildAdminActivationUrl, buildAdminResetUrl } from '../../src/modules/web/urls.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { createInjectFetch, parseLoginForm, TestBrowser, type BrowserResponse } from '../helpers/oidc.js';

const systemActor: AuditActor = { type: 'system', id: null };
const BASE = 'https://idp.test';
const ADMIN_PASSWORD = 'Admin-Password-123456';
const NEW_ADMIN_PASSWORD = 'Second-Admin-Password-789';
const RESET_PASSWORD = 'Reset-Admin-Password-456';
const CHANGED_PASSWORD = 'Changed-Admin-Password-999';

function csrfOf(html: string): string {
  const match = /name="_csrf"\s+value="([^"]+)"/.exec(html);
  if (!match) throw new Error('csrf field not found');
  return match[1]!;
}

function oneTimeToken(html: string, path: string): string | undefined {
  return new RegExp(`${path}/([A-Za-z0-9_-]+)`).exec(html)?.[1];
}

async function seedAdmin(pool: Pool) {
  const issued = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);
  const admin = await activateAdminWithToken(pool, issued.token, ADMIN_PASSWORD, systemActor);
  return admin;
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

describe('admin console administrator management', () => {
  let pool: Pool;
  let ctx: TestAppContext;
  let browser: TestBrowser;
  let rootAdmin: AdminUser;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    rootAdmin = await seedAdmin(pool);
    ctx = await createTestApp(pool);
    browser = new TestBrowser(createInjectFetch(ctx.app));
    expect((await loginAdmin(browser, 'root@example.com', ADMIN_PASSWORD)).status).toBe(303);
  });

  afterEach(async () => {
    await ctx.app.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('requires CREATE confirmation and shows a one-time activation link only once', async () => {
    const form = await browser.request(`${BASE}/admin/admins/new`);
    expect(form.status).toBe(200);
    const missing = await browser.postForm(`${BASE}/admin/admins`, {
      _csrf: csrfOf(form.body),
      email: 'second@example.com',
      displayName: 'Second Admin',
      confirm: 'create',
    });
    expect(missing.status).toBe(400);
    expect(await pool.query('SELECT 1 FROM admin_users')).toHaveProperty('rowCount', 1);

    const created = await browser.postForm(`${BASE}/admin/admins`, {
      _csrf: csrfOf(form.body),
      email: 'second@example.com',
      displayName: 'Second Admin',
      confirm: 'CREATE',
    });
    expect(created.status).toBe(200);
    expect(created.headers.get('cache-control')).toBe('no-store');
    const token = oneTimeToken(created.body, '/admin/activate');
    expect(token).toBeDefined();
    expect(created.body).toContain(buildAdminActivationUrl(BASE, token!));
    expect(created.body).not.toContain(ADMIN_PASSWORD);

    const stored = await pool.query<{ id: string; status: string }>(
      'SELECT id, status FROM admin_users WHERE email_normalized = $1',
      ['second@example.com'],
    );
    expect(stored.rows[0]?.status).toBe('pending_activation');

    const refresh = await browser.request(`${BASE}/admin/admins`);
    expect(refresh.body).not.toContain(token!);

    const activation = new TestBrowser(createInjectFetch(ctx.app));
    const activationPage = await activation.request(buildAdminActivationUrl(BASE, token!));
    expect(activationPage.status).toBe(200);
    const activated = await activation.postForm(buildAdminActivationUrl(BASE, token!), {
      _csrf: csrfOf(activationPage.body),
      password: NEW_ADMIN_PASSWORD,
    });
    expect(activated.status).toBe(303);
    expect((await getAdminById(pool, stored.rows[0]!.id))?.status).toBe('active');
    expect(
      (await loginAdmin(new TestBrowser(createInjectFetch(ctx.app)), 'second@example.com', NEW_ADMIN_PASSWORD))
        .status,
    ).toBe(303);

    const audit = await listAudit(pool, { eventType: 'admin.created', targetId: stored.rows[0]!.id });
    expect(audit.items).toHaveLength(1);
    expect(JSON.stringify(audit.items)).not.toContain(token!);
  });

  it('refuses to disable the last active super admin', async () => {
    const list = await browser.request(`${BASE}/admin/admins`);
    const blocked = await browser.postForm(`${BASE}/admin/admins/${rootAdmin.id}/status`, {
      _csrf: csrfOf(list.body),
      status: 'disabled',
    });
    expect(blocked.status).toBe(409);
    expect(blocked.body).toContain('最后一个');
    expect((await getAdminById(pool, rootAdmin.id))?.status).toBe('active');
  });

  it('issues a reset link that invalidates the target admin sessions', async () => {
    const issued = await createAdminUser(
      pool,
      { email: 'second@example.com', displayName: 'Second Admin' },
      systemActor,
    );
    await activateAdminWithToken(pool, issued.token, NEW_ADMIN_PASSWORD, systemActor);

    const secondBrowser = new TestBrowser(createInjectFetch(ctx.app));
    expect((await loginAdmin(secondBrowser, 'second@example.com', NEW_ADMIN_PASSWORD)).status).toBe(303);
    const oldSession = secondBrowser.jar.get('sso_admin_session');
    expect(oldSession).toBeDefined();
    expect(await getAdminSession(pool, oldSession!)).not.toBeNull();

    const list = await browser.request(`${BASE}/admin/admins`);
    const linked = await browser.postForm(`${BASE}/admin/admins/${issued.admin.id}/reset-link`, {
      _csrf: csrfOf(list.body),
    });
    expect(linked.status).toBe(200);
    expect(linked.headers.get('cache-control')).toBe('no-store');
    const token = oneTimeToken(linked.body, '/admin/reset-password');
    expect(token).toBeDefined();
    expect(linked.body).toContain(buildAdminResetUrl(BASE, token!));

    const resetBrowser = new TestBrowser(createInjectFetch(ctx.app));
    const resetPage = await resetBrowser.request(buildAdminResetUrl(BASE, token!));
    expect(resetPage.status).toBe(200);
    const reset = await resetBrowser.postForm(buildAdminResetUrl(BASE, token!), {
      _csrf: csrfOf(resetPage.body),
      password: RESET_PASSWORD,
    });
    expect(reset.status).toBe(303);
    expect(reset.headers.get('location')).toBe('/admin/login?reset=1');
    expect(await getAdminSession(pool, oldSession!)).toBeNull();
    expect(
      (await loginAdmin(new TestBrowser(createInjectFetch(ctx.app)), 'second@example.com', RESET_PASSWORD))
        .status,
    ).toBe(303);
  });

  it('changes the current admin password, clears the cookie and revokes its sessions', async () => {
    const oldSession = browser.jar.get('sso_admin_session');
    expect(oldSession).toBeDefined();
    const page = await browser.request(`${BASE}/admin/account`);
    expect(page.status).toBe(200);
    const changed = await browser.postForm(`${BASE}/admin/account`, {
      _csrf: csrfOf(page.body),
      currentPassword: ADMIN_PASSWORD,
      newPassword: CHANGED_PASSWORD,
    });
    expect(changed.status).toBe(303);
    expect(changed.headers.get('location')).toBe('/admin/login?password_changed=1');
    expect(changed.headers.get('cache-control')).toBe('no-store');
    expect(changed.headers.getSetCookie().some((value) => /^sso_admin_session=;/.test(value))).toBe(
      true,
    );
    expect(await getAdminSession(pool, oldSession!)).toBeNull();
    expect(
      (await loginAdmin(new TestBrowser(createInjectFetch(ctx.app)), 'root@example.com', CHANGED_PASSWORD))
        .status,
    ).toBe(303);
  });

  it('rejects a POST without CSRF', async () => {
    const response = await browser.postForm(`${BASE}/admin/admins`, {
      email: 'second@example.com',
      confirm: 'CREATE',
    });
    expect(response.status).toBe(403);
  });
});
