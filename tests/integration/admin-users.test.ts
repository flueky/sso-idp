import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  activateAdminWithToken,
  bootstrapFirstAdmin,
} from '../../src/modules/admins/service.js';
import {
  activateUser,
  createUser,
  getUserById,
  InvalidOneTimeTokenError,
  type User,
} from '../../src/modules/accounts/users.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { listUserSessions, recordProviderSessionSaved } from '../../src/modules/sessions/user-sessions.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { createInjectFetch, parseLoginForm, seedUser, TestBrowser, type BrowserResponse } from '../helpers/oidc.js';

const systemActor: AuditActor = { type: 'system', id: null };
const BASE = 'https://idp.test';
const ADMIN_PASSWORD = 'Admin-Password-123456';
const USER_PASSWORD = 'User-Password-123456';

function csrfOf(html: string): string {
  const match = /name="_csrf"\s+value="([^"]+)"/.exec(html);
  if (!match) throw new Error('csrf field not found');
  return match[1]!;
}

function oneTimeToken(html: string, path: string): string | undefined {
  return new RegExp(`${path}/([A-Za-z0-9_-]+)`).exec(html)?.[1];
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

async function seedAdmin(pool: Pool): Promise<void> {
  const issued = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);
  await activateAdminWithToken(pool, issued.token, ADMIN_PASSWORD, systemActor);
}

describe('admin console user management', () => {
  let pool: Pool;
  let ctx: TestAppContext;
  let browser: TestBrowser;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    await seedAdmin(pool);
    ctx = await createTestApp(pool);
    browser = new TestBrowser(createInjectFetch(ctx.app));
    expect((await loginAdmin(browser)).status).toBe(303);
  });

  afterEach(async () => {
    await ctx.app.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('creates a pending user and displays a one-time activation link with no-store', async () => {
    const list = await browser.request(`${BASE}/admin/users`);
    const created = await browser.postForm(`${BASE}/admin/users`, {
      _csrf: csrfOf(list.body),
      email: 'new@example.com',
      displayName: 'New User',
    });

    expect(created.status).toBe(200);
    expect(created.headers.get('cache-control')).toBe('no-store');
    expect(created.body).toContain('/activate/');
    const token = oneTimeToken(created.body, '/activate');
    expect(token).toBeDefined();

    const stored = await pool.query<{ id: string; status: string }>(
      'SELECT id, status FROM users WHERE email_normalized = $1',
      ['new@example.com'],
    );
    expect(stored.rows[0]?.status).toBe('pending_activation');
    const audit = await listAudit(pool, { eventType: 'user.created', targetId: stored.rows[0]!.id });
    expect(audit.items).toHaveLength(1);
    expect(
      (await listAudit(pool, { eventType: 'user.activation_issued', targetId: stored.rows[0]!.id }))
        .items,
    ).toHaveLength(1);

    const detail = await browser.request(`${BASE}/admin/users/${stored.rows[0]!.id}`);
    expect(detail.body).not.toContain(token!);

    const reissued = await browser.postForm(
      `${BASE}/admin/users/${stored.rows[0]!.id}/activation-link`,
      { _csrf: csrfOf(detail.body) },
    );
    expect(reissued.status).toBe(200);
    const replacement = oneTimeToken(reissued.body, '/activate');
    expect(replacement).toBeDefined();
    expect(replacement).not.toBe(token);
    await expect(activateUser(pool, token!, USER_PASSWORD, systemActor)).rejects.toBeInstanceOf(
      InvalidOneTimeTokenError,
    );
  });

  it('renders a user profile and escapes user-controlled values without leaking a password hash', async () => {
    const seeded = await seedUser(pool, {
      email: 'profile@example.com',
      displayName: '<script>alert(1)</script>',
      password: USER_PASSWORD,
    });

    const detail = await browser.request(`${BASE}/admin/users/${seeded.user.id}`);
    expect(detail.status).toBe(200);
    expect(detail.body).toContain('profile@example.com');
    expect(detail.body).not.toContain('<script>alert(1)</script>');
    expect(detail.body).toContain('&lt;script&gt;');
    expect(detail.body).not.toContain(seeded.user.passwordHash!);
  });

  it('disables a user and revokes SSO sessions with reason admin_disabled', async () => {
    const seeded = await seedUser(pool, { email: 'disable@example.com', password: USER_PASSWORD });
    await recordProviderSessionSaved(pool, {
      providerUid: 'disable-uid',
      userId: seeded.user.id,
      ip: '203.0.113.9',
      userAgent: 'UA',
    });
    await pool.query(
      `INSERT INTO oidc_models (model, id_hash, uid, account_id, payload, expires_at)
       VALUES ('Session', $1, 'disable-uid', $2, '{}'::jsonb, now() + interval '1 hour')`,
      [randomUUID(), seeded.user.id],
    );

    const detail = await browser.request(`${BASE}/admin/users/${seeded.user.id}`);
    const disabled = await browser.postForm(`${BASE}/admin/users/${seeded.user.id}/status`, {
      _csrf: csrfOf(detail.body),
      status: 'disabled',
    });
    expect(disabled.status).toBe(303);
    expect(disabled.headers.get('location')).toBe(`/admin/users/${seeded.user.id}`);

    expect((await getUserById(pool, seeded.user.id))?.status).toBe('disabled');
    const sessions = await listUserSessions(pool, { userId: seeded.user.id });
    expect(sessions).toHaveLength(1);
    expect(sessions[0]?.revokedAt).not.toBeNull();
    expect(sessions[0]?.revokeReason).toBe('admin_disabled');
    const models = await pool.query('SELECT 1 FROM oidc_models WHERE account_id = $1', [seeded.user.id]);
    expect(models.rows).toHaveLength(0);
    const audit = await listAudit(pool, { eventType: 'user.disabled', targetId: seeded.user.id });
    expect(audit.items).toHaveLength(1);
    const sessionAudit = await listAudit(pool, {
      eventType: 'session.revoked',
      targetId: seeded.user.id,
    });
    expect(sessionAudit.items[0]?.metadata).toMatchObject({ reason: 'admin_disabled' });

    const reenabled = await browser.postForm(`${BASE}/admin/users/${seeded.user.id}/status`, {
      _csrf: csrfOf(detail.body),
      status: 'active',
    });
    expect(reenabled.status).toBe(303);
    expect((await getUserById(pool, seeded.user.id))?.status).toBe('active');
  });

  it('refuses to activate a pending account directly', async () => {
    const pending = await createUser(
      pool,
      { email: 'pending@example.com', displayName: 'Pending' },
      systemActor,
    );
    const detail = await browser.request(`${BASE}/admin/users/${pending.id}`);
    const enabled = await browser.postForm(`${BASE}/admin/users/${pending.id}/status`, {
      _csrf: csrfOf(detail.body),
      status: 'active',
    });
    expect(enabled.status).toBe(400);
    expect((await getUserById(pool, pending.id))?.status).toBe('pending_activation');
    expect((await getUserById(pool, pending.id))?.passwordHash).toBeNull();
  });

  it('issues a password reset link page for an active user', async () => {
    const seeded = await seedUser(pool, { email: 'reset@example.com', password: USER_PASSWORD });
    const detail = await browser.request(`${BASE}/admin/users/${seeded.user.id}`);
    const reset = await browser.postForm(`${BASE}/admin/users/${seeded.user.id}/reset-link`, {
      _csrf: csrfOf(detail.body),
    });
    expect(reset.status).toBe(200);
    expect(reset.headers.get('cache-control')).toBe('no-store');
    expect(reset.body).toContain('/reset-password/');
    expect(oneTimeToken(reset.body, '/reset-password')).toBeDefined();
    const audit = await listAudit(pool, {
      eventType: 'user.password_reset_issued',
      targetId: seeded.user.id,
    });
    expect(audit.items).toHaveLength(1);
  });

  it('requires DELETE confirmation before soft-deleting a user and revoking sessions', async () => {
    const seeded = await seedUser(pool, { email: 'delete@example.com', password: USER_PASSWORD });
    await recordProviderSessionSaved(pool, {
      providerUid: 'delete-uid',
      userId: seeded.user.id,
    });

    const confirm = await browser.request(`${BASE}/admin/users/${seeded.user.id}/delete`);
    expect(confirm.status).toBe(200);
    expect(confirm.body).toContain('DELETE');
    const csrf = csrfOf(confirm.body);

    const missing = await browser.postForm(`${BASE}/admin/users/${seeded.user.id}/delete`, {
      _csrf: csrf,
      confirm: 'delete',
    });
    expect(missing.status).toBe(400);
    expect((await getUserById(pool, seeded.user.id))?.deletedAt).toBeNull();

    const removed = await browser.postForm(`${BASE}/admin/users/${seeded.user.id}/delete`, {
      _csrf: csrf,
      confirm: 'DELETE',
    });
    expect(removed.status).toBe(303);
    expect(removed.headers.get('location')).toBe('/admin/users');
    expect(await getUserById(pool, seeded.user.id)).toBeNull();
    const raw = await pool.query<{ deleted_at: Date | null; status: string }>(
      'SELECT deleted_at, status FROM users WHERE id = $1',
      [seeded.user.id],
    );
    expect(raw.rows[0]?.deleted_at).not.toBeNull();
    expect(raw.rows[0]?.status).toBe('disabled');
    const sessions = await listUserSessions(pool, { userId: seeded.user.id });
    expect(sessions[0]?.revokeReason).toBe('admin_deleted');
    const audit = await listAudit(pool, { eventType: 'user.deleted', targetId: seeded.user.id });
    expect(audit.items).toHaveLength(1);
  });

  it('unlocks a locked user', async () => {
    const seeded = await seedUser(pool, { email: 'unlock@example.com', password: USER_PASSWORD });
    await pool.query(
      `UPDATE users SET status = 'locked', locked_until = now() + interval '10 minutes',
         failed_login_count = 5 WHERE id = $1`,
      [seeded.user.id],
    );
    const detail = await browser.request(`${BASE}/admin/users/${seeded.user.id}`);
    const unlocked = await browser.postForm(`${BASE}/admin/users/${seeded.user.id}/unlock`, {
      _csrf: csrfOf(detail.body),
    });
    expect(unlocked.status).toBe(303);
    const user = await getUserById(pool, seeded.user.id);
    expect(user?.status).toBe('active');
    expect(user?.lockedUntil).toBeNull();
    expect(user?.failedLoginCount).toBe(0);
  });

  it('updates a user profile', async () => {
    const seeded = await seedUser(pool, { email: 'edit@example.com', password: USER_PASSWORD });
    const detail = await browser.request(`${BASE}/admin/users/${seeded.user.id}`);
    const updated = await browser.postForm(`${BASE}/admin/users/${seeded.user.id}`, {
      _csrf: csrfOf(detail.body),
      email: 'edited@example.com',
      displayName: 'Edited User',
    });
    expect(updated.status).toBe(303);
    const user: User | null = await getUserById(pool, seeded.user.id);
    expect(user?.email).toBe('edited@example.com');
    expect(user?.displayName).toBe('Edited User');
  });

  it('filters the user list by q and status and paginates at 20 rows', async () => {
    for (let index = 0; index < 21; index += 1) {
      await createUser(
        pool,
        {
          email: `list${String(index).padStart(2, '0')}@example.com`,
          displayName: `List ${index}`,
        },
        systemActor,
      );
    }

    const first = await browser.request(`${BASE}/admin/users`);
    expect(first.status).toBe(200);
    const second = await browser.request(`${BASE}/admin/users?page=2`);
    expect(second.body).not.toBe(first.body);

    const filtered = await browser.request(
      `${BASE}/admin/users?q=list00&status=pending_activation`,
    );
    expect(filtered.body).toContain('list00@example.com');
    expect(filtered.body).not.toContain('list01@example.com');
  });
});
