import { createHash } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { authenticateUser } from '../../src/modules/accounts/authenticate.js';
import { verifyPassword } from '../../src/modules/accounts/password.js';
import {
  activateUser,
  createUser,
  issueUserActivationToken,
  issueUserPasswordResetToken,
  type User,
} from '../../src/modules/accounts/users.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import {
  listUserSessions,
  recordProviderSessionSaved,
} from '../../src/modules/sessions/user-sessions.js';
import { updateSettings } from '../../src/modules/settings/service.js';
import { renderSimplePage } from '../../src/modules/web/account.js';
import {
  buildActivationUrl,
  buildAdminActivationUrl,
  buildAdminResetUrl,
  buildUserResetUrl,
} from '../../src/modules/web/urls.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { createInjectFetch, parseLoginForm, TestBrowser } from '../helpers/oidc.js';

const systemActor: AuditActor = { type: 'system', id: null };
const BASE = 'https://idp.test';
const PASSWORD = 'Portal-Password-123';
const NEW_PASSWORD = 'Another-Password-456';

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

async function createActiveUser(
  pool: Pool,
  options: { email?: string; displayName?: string; password?: string } = {},
): Promise<{ user: User; email: string; password: string }> {
  const email = options.email ?? `user-${createHash('sha256').update(String(Math.random())).digest('hex').slice(0, 8)}@example.com`;
  const password = options.password ?? PASSWORD;
  const created = await createUser(
    pool,
    { email, displayName: options.displayName ?? 'Portal User' },
    systemActor,
  );
  const { token } = await issueUserActivationToken(pool, created.id, systemActor);
  const user = await activateUser(pool, token, password, systemActor);
  return { user, email, password };
}

function formCsrf(html: string): string {
  return parseLoginForm(html).csrf;
}

describe('account URLs', () => {
  it('builds activation/reset URLs from the issuer with token encoding where specified', () => {
    expect(buildActivationUrl('https://idp.test', 'tk/1+2=')).toBe(
      'https://idp.test/activate/tk%2F1%2B2%3D',
    );
    expect(buildUserResetUrl('https://idp.test', 'tk/1+2=')).toBe(
      'https://idp.test/reset-password/tk/1+2=',
    );
    expect(buildAdminActivationUrl('https://idp.test', 'tk-1')).toBe(
      'https://idp.test/admin/activate/tk-1',
    );
    expect(buildAdminResetUrl('https://idp.test', 'tk-1')).toBe(
      'https://idp.test/admin/reset-password/tk-1',
    );
  });
});

describe('account route helpers', () => {
  it('escapes HTML special characters in simple error pages', () => {
    const payload = `<script>alert("x")</script>&'`;
    const html = renderSimplePage(payload);
    expect(html).not.toContain(payload);
    expect(html).not.toContain('<script>');
    expect(html).toContain('&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&amp;&#39;');
  });
});

describe('account portal', () => {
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

  async function loginPortal(email: string, password: string) {
    const page = await browser.request(`${BASE}/account/login`);
    expect(page.status).toBe(200);
    const form = parseLoginForm(page.body);
    return browser.postForm(new URL(form.action, BASE).href, {
      _csrf: form.csrf,
      email,
      password,
    });
  }

  it('renders the activation form, rejects weak passwords, activates once, and rejects token reuse', async () => {
    const created = await createUser(
      pool,
      { email: 'activate@example.com', displayName: 'Activate User' },
      systemActor,
    );
    const { token } = await issueUserActivationToken(pool, created.id, systemActor);

    const page = await browser.request(buildActivationUrl(BASE, token));
    expect(page.status).toBe(200);
    expect(page.body).toContain('<form');
    expect(page.body).toContain('name="_csrf"');

    const csrf = formCsrf(page.body);
    const weak = await browser.postForm(buildActivationUrl(BASE, token), {
      _csrf: csrf,
      password: 'short',
    });
    expect(weak.status).toBe(400);
    expect(weak.body).not.toContain('short');
    expect((await pool.query('SELECT status FROM users WHERE id = $1', [created.id])).rows[0]?.status).toBe(
      'pending_activation',
    );

    const success = await browser.postForm(buildActivationUrl(BASE, token), {
      _csrf: csrf,
      password: PASSWORD,
    });
    expect(success.status).toBe(303);
    expect(success.headers.get('location')).toBe('/account/login?activated=1');

    const activated = await pool.query<{ status: string; password_hash: string }>(
      'SELECT status, password_hash FROM users WHERE id = $1',
      [created.id],
    );
    expect(activated.rows[0]?.status).toBe('active');
    await expect(verifyPassword(activated.rows[0]!.password_hash, PASSWORD)).resolves.toBe(true);

    const reused = await browser.postForm(buildActivationUrl(BASE, token), {
      _csrf: csrf,
      password: PASSWORD,
    });
    expect(reused.status).toBe(400);
    const audit = await listAudit(pool, { eventType: 'user.activated', targetId: created.id });
    expect(audit.items).toHaveLength(1);
    expect(JSON.stringify(audit.items)).not.toContain(token);
  });

  it('rejects activation and reset POSTs without a valid CSRF token', async () => {
    const created = await createUser(
      pool,
      { email: 'csrf@example.com', displayName: 'CSRF User' },
      systemActor,
    );
    const activationToken = (await issueUserActivationToken(pool, created.id, systemActor)).token;
    const activation = await browser.postForm(buildActivationUrl(BASE, activationToken), {
      password: PASSWORD,
    });
    expect(activation.status).toBe(400);

    const { user } = await createActiveUser(pool, { email: 'reset-csrf@example.com' });
    const resetToken = (await issueUserPasswordResetToken(pool, user.id, systemActor)).token;
    const reset = await browser.postForm(buildUserResetUrl(BASE, resetToken), {
      password: NEW_PASSWORD,
    });
    expect(reset.status).toBe(400);
    await expect(
      verifyPassword(
        (await pool.query<{ password_hash: string }>('SELECT password_hash FROM users WHERE id = $1', [user.id]))
          .rows[0]!.password_hash,
        PASSWORD,
      ),
    ).resolves.toBe(true);
  });

  it('resets the password, revokes all SSO and portal sessions, and allows the new password', async () => {
    const { user, email } = await createActiveUser(pool, { email: 'reset@example.com' });
    await recordProviderSessionSaved(pool, {
      providerUid: 'reset-uid-1',
      userId: user.id,
      ip: '203.0.113.1',
      userAgent: 'UA',
    });
    const login = await loginPortal(email, PASSWORD);
    expect(login.status).toBe(303);
    expect(login.headers.get('location')).toBe('/account');
    const portalBefore = await pool.query<{ token_hash: string }>(
      'SELECT token_hash FROM portal_sessions WHERE user_id = $1 AND revoked_at IS NULL',
      [user.id],
    );
    expect(portalBefore.rows).toHaveLength(1);

    const token = (await issueUserPasswordResetToken(pool, user.id, systemActor)).token;
    const page = await browser.request(buildUserResetUrl(BASE, token));
    expect(page.status).toBe(200);
    const csrf = formCsrf(page.body);
    const reset = await browser.postForm(buildUserResetUrl(BASE, token), {
      _csrf: csrf,
      password: NEW_PASSWORD,
    });
    expect(reset.status).toBe(303);
    expect(reset.headers.get('location')).toBe('/account/login?reset=1');

    const after = await pool.query<{ password_hash: string }>(
      'SELECT password_hash FROM users WHERE id = $1',
      [user.id],
    );
    await expect(verifyPassword(after.rows[0]!.password_hash, NEW_PASSWORD)).resolves.toBe(true);
    await expect(
      verifyPassword(after.rows[0]!.password_hash, PASSWORD),
    ).resolves.toBe(false);
    expect(await listUserSessions(pool, { userId: user.id, activeOnly: true })).toHaveLength(0);
    const portalAfter = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM portal_sessions WHERE user_id = $1 AND revoked_at IS NOT NULL',
      [user.id],
    );
    expect(portalAfter.rows[0]?.count).toBe(1);

    const staleAccount = await browser.request(`${BASE}/account`);
    expect(staleAccount.status).toBe(303);
    expect(staleAccount.headers.get('location')).toBe('/account/login');

    const reauth = await authenticateUser(pool, {
      email,
      password: NEW_PASSWORD,
      ip: '203.0.113.2',
    });
    expect(reauth.ok).toBe(true);
    const audit = await listAudit(pool, { eventType: 'session.revoked' });
    expect(audit.items.some((item) => (item.metadata as { reason?: string }).reason === 'password_reset')).toBe(true);

    const reused = await browser.postForm(buildUserResetUrl(BASE, token), {
      _csrf: csrf,
      password: PASSWORD,
    });
    expect(reused.status).toBe(400);
  });

  it('sets a hardened portal cookie on login and returns unified 401/429 failures', async () => {
    const { email } = await createActiveUser(pool, { email: 'login@example.com' });
    const page = await browser.request(`${BASE}/account/login`);
    expect(page.status).toBe(200);
    expect(page.body).toContain('name="_csrf"');

    const form = parseLoginForm(page.body);
    const wrong = await browser.postForm(new URL(form.action, BASE).href, {
      _csrf: form.csrf,
      email,
      password: 'Wrong-Password-1',
    });
    expect(wrong.status).toBe(401);
    expect(wrong.body).not.toContain('Wrong-Password-1');

    const unknown = await browser.postForm(new URL(form.action, BASE).href, {
      _csrf: form.csrf,
      email: 'nobody@example.com',
      password: 'Wrong-Password-1',
    });
    expect(unknown.status).toBe(401);
    expect(unknown.body).toBe(wrong.body);

    const success = await browser.postForm(new URL(form.action, BASE).href, {
      _csrf: form.csrf,
      email,
      password: PASSWORD,
    });
    expect(success.status).toBe(303);
    expect(success.headers.get('location')).toBe('/account');
    const cookies = success.headers.getSetCookie();
    const portalCookie = cookies.find((value) => value.startsWith('sso_portal_session='));
    expect(portalCookie).toBeDefined();
    expect(portalCookie).toContain('Path=/account');
    expect(portalCookie).toContain('HttpOnly');
    expect(portalCookie).toContain('SameSite=Lax');
    expect(portalCookie).toContain('Secure');

    const rawToken = browser.jar.get('sso_portal_session');
    expect(rawToken).toBeDefined();
    const stored = await pool.query<{ token_hash: string }>(
      'SELECT token_hash FROM portal_sessions WHERE revoked_at IS NULL',
    );
    expect(stored.rows).toHaveLength(1);
    expect(stored.rows[0]?.token_hash).toBe(sha256Hex(rawToken!));
    expect(stored.rows[0]?.token_hash).not.toBe(rawToken);
  });

  it('marks CSRF and portal cookies Secure for an uppercase HTTPS issuer scheme', async () => {
    const upperCtx = await createTestApp(pool, { ISSUER: 'HTTPS://idp.test' });
    try {
      const upperBrowser = new TestBrowser(createInjectFetch(upperCtx.app));
      const { email } = await createActiveUser(pool, { email: 'upper@example.com' });

      const loginPage = await upperBrowser.request(`${BASE}/account/login`);
      expect(loginPage.status).toBe(200);
      const csrfCookie = loginPage
        .headers.getSetCookie()
        .find((value) => value.startsWith('sso_csrf='));
      expect(csrfCookie).toBeDefined();
      expect(csrfCookie).toContain('Secure');

      const form = parseLoginForm(loginPage.body);
      const login = await upperBrowser.postForm(new URL(form.action, BASE).href, {
        _csrf: form.csrf,
        email,
        password: PASSWORD,
      });
      expect(login.status).toBe(303);
      const portalCookie = login
        .headers.getSetCookie()
        .find((value) => value.startsWith('sso_portal_session='));
      expect(portalCookie).toBeDefined();
      expect(portalCookie).toContain('Secure');
      expect(portalCookie).toContain('Path=/account');
    } finally {
      await upperCtx.app.close();
    }
  });

  it('returns 429 for portal login once the IP failure limit is reached', async () => {
    const { email } = await createActiveUser(pool, { email: 'limited@example.com' });
    await updateSettings(pool, { ipFailureLimit: 2 });
    const page = await browser.request(`${BASE}/account/login`);
    const form = parseLoginForm(page.body);
    const action = new URL(form.action, BASE).href;

    expect(
      (await browser.postForm(action, { _csrf: form.csrf, email, password: 'bad-1' })).status,
    ).toBe(401);
    expect(
      (await browser.postForm(action, { _csrf: form.csrf, email, password: 'bad-2' })).status,
    ).toBe(401);
    const limited = await browser.postForm(action, {
      _csrf: form.csrf,
      email,
      password: PASSWORD,
    });
    expect(limited.status).toBe(429);
    expect(limited.body).toContain('尝试次数过多');
  });

  it('redirects anonymous /account requests and rejects CSRF-less login POSTs', async () => {
    const anonymous = await browser.request(`${BASE}/account`);
    expect(anonymous.status).toBe(303);
    expect(anonymous.headers.get('location')).toBe('/account/login');

    const noCsrf = await browser.postForm(`${BASE}/account/login`, {
      email: 'nobody@example.com',
      password: 'whatever',
    });
    expect(noCsrf.status).toBe(401);
  });

  it('lists only the current user sessions, permits self-revocation, and 404s on others', async () => {
    const alice = await createActiveUser(pool, { email: 'alice@example.com' });
    const bob = await createActiveUser(pool, { email: 'bob@example.com' });
    await recordProviderSessionSaved(pool, {
      providerUid: 'alice-uid',
      userId: alice.user.id,
      ip: '203.0.113.10',
      userAgent: 'Alice UA',
    });
    await recordProviderSessionSaved(pool, {
      providerUid: 'bob-uid',
      userId: bob.user.id,
      ip: '203.0.113.11',
      userAgent: 'Bob UA',
    });
    const aliceSession = (await listUserSessions(pool, { userId: alice.user.id }))[0]!;
    const bobSession = (await listUserSessions(pool, { userId: bob.user.id }))[0]!;

    expect((await loginPortal(alice.email, alice.password)).status).toBe(303);
    const account = await browser.request(`${BASE}/account`);
    expect(account.status).toBe(200);
    expect(account.body).toContain(aliceSession.id);
    expect(account.body).not.toContain(bobSession.id);
    expect(account.body).toContain('203.0.113.10');

    const csrf = formCsrf(account.body);
    const foreign = await browser.postForm(
      `${BASE}/account/sessions/${bobSession.id}/revoke`,
      { _csrf: csrf },
    );
    expect(foreign.status).toBe(404);
    expect(
      (await listUserSessions(pool, { userId: bob.user.id, activeOnly: true })).map((s) => s.id),
    ).toContain(bobSession.id);

    const own = await browser.postForm(
      `${BASE}/account/sessions/${aliceSession.id}/revoke`,
      { _csrf: csrf },
    );
    expect(own.status).toBe(303);
    expect(own.headers.get('location')).toBe('/account');
    expect(await listUserSessions(pool, { userId: alice.user.id, activeOnly: true })).toHaveLength(0);
    const audit = await listAudit(pool, { eventType: 'session.revoked' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.metadata).toMatchObject({ reason: 'user_revoked' });
  });

  it('changes the password, revokes all SSO sessions and other portal sessions, keeping the current one', async () => {
    const { user, email } = await createActiveUser(pool, { email: 'change@example.com' });
    await recordProviderSessionSaved(pool, {
      providerUid: 'change-uid-1',
      userId: user.id,
    });
    expect((await loginPortal(email, PASSWORD)).status).toBe(303);
    const second = await createPortalSessionForTest(pool, user.id);
    expect(second).toBeDefined();

    const account = await browser.request(`${BASE}/account`);
    expect(account.status).toBe(200);
    const csrf = formCsrf(account.body);
    const changed = await browser.postForm(`${BASE}/account/password`, {
      _csrf: csrf,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
    });
    expect(changed.status).toBe(303);
    expect(changed.headers.get('location')).toBe('/account?password_changed=1');

    const stored = await pool.query<{ password_hash: string }>(
      'SELECT password_hash FROM users WHERE id = $1',
      [user.id],
    );
    await expect(verifyPassword(stored.rows[0]!.password_hash, NEW_PASSWORD)).resolves.toBe(true);
    await expect(verifyPassword(stored.rows[0]!.password_hash, PASSWORD)).resolves.toBe(false);
    expect(await listUserSessions(pool, { userId: user.id, activeOnly: true })).toHaveLength(0);

    const portal = await pool.query<{ token_hash: string; revoked_at: Date | null }>(
      'SELECT token_hash, revoked_at FROM portal_sessions WHERE user_id = $1',
      [user.id],
    );
    expect(portal.rows).toHaveLength(2);
    expect(portal.rows.filter((row) => row.revoked_at !== null)).toHaveLength(1);
    const currentHash = sha256Hex(browser.jar.get('sso_portal_session')!);
    expect(portal.rows.find((row) => row.token_hash === currentHash)?.revoked_at).toBeNull();
    expect((await browser.request(`${BASE}/account`)).status).toBe(200);
  });

  it('escapes user-controlled output and invalidates the portal session on logout', async () => {
    const displayName = '<script>alert(1)</script>';
    const { user, email } = await createActiveUser(pool, {
      email: 'escape@example.com',
      displayName,
    });
    expect((await loginPortal(email, PASSWORD)).status).toBe(303);
    const account = await browser.request(`${BASE}/account`);
    expect(account.body).not.toContain(displayName);
    expect(account.body).toContain('&lt;script&gt;');

    const rawToken = browser.jar.get('sso_portal_session')!;
    const logout = await browser.postForm(`${BASE}/account/logout`, {
      _csrf: formCsrf(account.body),
    });
    expect(logout.status).toBe(303);
    expect(logout.headers.get('location')).toBe('/account/login');
    const clearing = logout.headers.getSetCookie().find((value) => value.startsWith('sso_portal_session='));
    expect(clearing).toContain('Path=/account');
    expect(clearing).toContain('Max-Age=0');

    const replay = await ctx.app.inject({
      method: 'GET',
      url: '/account',
      headers: { cookie: `sso_portal_session=${rawToken}` },
    });
    expect(replay.statusCode).toBe(303);
    expect(replay.headers.location).toBe('/account/login');
    const audit = await listAudit(pool, {
      eventType: 'portal.session.revoked',
      targetId: undefined,
    });
    expect(audit.items.some((item) => item.actorId === user.id)).toBe(true);
    expect(JSON.stringify(audit.items)).not.toContain(rawToken);
  });
});

async function createPortalSessionForTest(pool: Pool, userId: string) {
  const { createPortalSession } = await import('../../src/modules/sessions/portal-sessions.js');
  return createPortalSession(pool, userId, { ip: '203.0.113.99', userAgent: 'extra' });
}
