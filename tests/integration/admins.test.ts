import { createHash, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { verifyPassword } from '../../src/modules/accounts/password.js';
import { identifierHash } from '../../src/modules/accounts/throttle.js';
import {
  EmailConflictError,
  InvalidCurrentPasswordError,
  InvalidEmailError,
  InvalidOneTimeTokenError,
  PasswordPolicyError,
} from '../../src/modules/accounts/users.js';
import {
  AdminAlreadyInitializedError,
  AdminNotFoundError,
  AdminStateError,
  LastAdminError,
  activateAdminWithToken,
  authenticateAdmin,
  bootstrapFirstAdmin,
  changeAdminPassword,
  createAdminUser,
  issueAdminPasswordResetToken,
  listAdmins,
  resetAdminPasswordByToken,
  setAdminDisabled,
} from '../../src/modules/admins/service.js';
import { createAdminSession, getAdminSession } from '../../src/modules/admins/sessions.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const systemActor: AuditActor = { type: 'system', id: null };
const PASSWORD = 'Admin-Password-123456';
const OTHER_PASSWORD = 'Other-Password-654321';
const WRONG_PASSWORD = 'Wrong-Password-000000';

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function adminActor(id: string): AuditActor {
  return {
    type: 'admin',
    id,
    ip: '203.0.113.50',
    userAgent: 'vitest-admin',
    requestId: 'req-admin',
  };
}

async function createActiveAdmin(
  pool: Pool,
  email = 'root@example.com',
  password = PASSWORD,
) {
  const { token } = await bootstrapFirstAdmin(pool, email, systemActor);
  return activateAdminWithToken(pool, token, password, systemActor);
}

async function addActiveAdmin(
  pool: Pool,
  actor: AuditActor,
  email = 'second@example.com',
  password = PASSWORD,
) {
  const { token } = await createAdminUser(
    pool,
    { email, displayName: 'Second Admin' },
    actor,
  );
  return activateAdminWithToken(pool, token, password, actor);
}

describe('admin users service', () => {
  let pool: Pool;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
  });

  afterEach(async () => {
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('bootstraps the first pending super admin with a 24h hashed activation token and audit', async () => {
    const before = Date.now();
    const { admin, token, expiresAt } = await bootstrapFirstAdmin(
      pool,
      '  Root@Example.com ',
      systemActor,
    );

    expect(admin.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    expect(admin.email).toBe('root@example.com');
    expect(admin.emailNormalized).toBe('root@example.com');
    expect(admin.displayName).toBe('');
    expect(admin.role).toBe('super_admin');
    expect(admin.status).toBe('pending_activation');
    expect(admin.passwordHash).toBeNull();
    expect(admin.failedLoginCount).toBe(0);
    expect(admin.lockedUntil).toBeNull();
    expect(admin.lastLoginAt).toBeNull();
    expect(admin.createdAt).toBeInstanceOf(Date);
    expect(admin.updatedAt).toBeInstanceOf(Date);

    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(expiresAt).toBeInstanceOf(Date);
    const ttlMs = expiresAt.getTime() - before;
    expect(ttlMs).toBeGreaterThan(23.5 * 3600 * 1000);
    expect(ttlMs).toBeLessThanOrEqual(24 * 3600 * 1000 + 5000);

    const storedAdmin = await pool.query<{
      email_normalized: string;
      role: string;
      status: string;
      password_hash: string | null;
    }>('SELECT email_normalized, role, status, password_hash FROM admin_users WHERE id = $1', [
      admin.id,
    ]);
    expect(storedAdmin.rows[0]).toEqual({
      email_normalized: 'root@example.com',
      role: 'super_admin',
      status: 'pending_activation',
      password_hash: null,
    });

    const tokenRows = await pool.query<{
      subject_type: string;
      subject_id: string;
      purpose: string;
      token_hash: string;
      consumed_at: Date | null;
    }>(
      `SELECT subject_type, subject_id, purpose, token_hash, consumed_at
         FROM one_time_tokens`,
    );
    expect(tokenRows.rows).toHaveLength(1);
    expect(tokenRows.rows[0]).toEqual({
      subject_type: 'admin',
      subject_id: admin.id,
      purpose: 'admin_activation',
      token_hash: sha256Hex(token),
      consumed_at: null,
    });
    expect(JSON.stringify(tokenRows.rows)).not.toContain(token);

    const audit = await listAudit(pool, { eventType: 'admin.created', targetId: admin.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.actorType).toBe('system');
    expect(audit.items[0]?.targetType).toBe('admin');
    expect(audit.items[0]?.metadata).toMatchObject({
      status: 'pending_activation',
      emailMasked: 'r***@example.com',
      displayName: '',
      role: 'super_admin',
    });
    const serialized = JSON.stringify(audit.items);
    expect(serialized).not.toContain(token);
    expect(serialized).not.toContain('root@example.com');
  });

  it('rejects a second bootstrap whenever any admin record already exists', async () => {
    await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);

    await expect(
      bootstrapFirstAdmin(pool, 'other@example.com', systemActor),
    ).rejects.toBeInstanceOf(AdminAlreadyInitializedError);
    await expect(
      bootstrapFirstAdmin(pool, 'not-an-email', systemActor),
    ).rejects.toBeInstanceOf(AdminAlreadyInitializedError);

    const count = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM admin_users',
    );
    expect(count.rows[0]?.count).toBe(1);
  });

  it('rejects a malformed bootstrap email when no admin exists yet', async () => {
    await expect(bootstrapFirstAdmin(pool, 'not-an-email', systemActor)).rejects.toBeInstanceOf(
      InvalidEmailError,
    );
    const count = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM admin_users',
    );
    expect(count.rows[0]?.count).toBe(0);
  });

  it('creates additional pending admins, rejects duplicate emails, and lists admins', async () => {
    const first = await createActiveAdmin(pool);
    const before = Date.now();
    const { admin: second, token, expiresAt } = await createAdminUser(
      pool,
      { email: '  Second@Example.com ', displayName: '  Second Admin  ' },
      adminActor(first.id),
    );

    expect(second.id).not.toBe(first.id);
    expect(second.email).toBe('second@example.com');
    expect(second.emailNormalized).toBe('second@example.com');
    expect(second.displayName).toBe('Second Admin');
    expect(second.role).toBe('super_admin');
    expect(second.status).toBe('pending_activation');
    expect(second.passwordHash).toBeNull();
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(expiresAt.getTime() - before).toBeGreaterThan(23.5 * 3600 * 1000);

    const createdAudit = await listAudit(pool, {
      eventType: 'admin.created',
      targetId: second.id,
    });
    expect(createdAudit.items).toHaveLength(1);
    expect(createdAudit.items[0]?.actorType).toBe('admin');
    expect(createdAudit.items[0]?.actorId).toBe(first.id);

    await expect(
      createAdminUser(pool, { email: 'SECOND@example.com' }, systemActor),
    ).rejects.toBeInstanceOf(EmailConflictError);

    const { admin: third } = await createAdminUser(
      pool,
      { email: 'third@example.com' },
      systemActor,
    );
    expect(third.displayName).toBe('');

    const admins = await listAdmins(pool);
    expect(admins).toHaveLength(3);
    expect(admins.map((item) => item.id).sort()).toEqual(
      [first.id, second.id, third.id].sort(),
    );
    expect(admins.find((item) => item.id === first.id)?.passwordHash).toMatch(/^\$argon2id\$/);
    expect(admins.find((item) => item.id === second.id)?.status).toBe('pending_activation');
  });

  it('activates a pending admin with a one-time token after enforcing password policy first', async () => {
    const { admin, token } = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);

    await expect(activateAdminWithToken(pool, token, 'short', systemActor)).rejects.toBeInstanceOf(
      PasswordPolicyError,
    );
    const unconsumed = await pool.query<{ consumed_at: Date | null; password_hash: string | null; status: string }>(
      `SELECT t.consumed_at, a.password_hash, a.status
         FROM one_time_tokens t
         JOIN admin_users a ON a.id = t.subject_id
        WHERE t.token_hash = $1`,
      [sha256Hex(token)],
    );
    expect(unconsumed.rows[0]).toEqual({
      consumed_at: null,
      password_hash: null,
      status: 'pending_activation',
    });

    const activated = await activateAdminWithToken(pool, token, PASSWORD, systemActor);
    expect(activated.id).toBe(admin.id);
    expect(activated.status).toBe('active');
    expect(activated.passwordHash?.startsWith('$argon2id$')).toBe(true);
    expect(activated.failedLoginCount).toBe(0);
    expect(activated.lockedUntil).toBeNull();
    expect(activated.lastLoginAt).toBeNull();
    await expect(verifyPassword(activated.passwordHash!, PASSWORD)).resolves.toBe(true);

    await expect(activateAdminWithToken(pool, token, PASSWORD, systemActor)).rejects.toBeInstanceOf(
      InvalidOneTimeTokenError,
    );
    await expect(
      activateAdminWithToken(pool, 'not-a-real-token', PASSWORD, systemActor),
    ).rejects.toBeInstanceOf(InvalidOneTimeTokenError);

    const audit = await listAudit(pool, { eventType: 'admin.activated', targetId: admin.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.metadata).toMatchObject({
      status: 'active',
      purpose: 'admin_activation',
    });
    const serialized = JSON.stringify(audit.items);
    expect(serialized).not.toContain(PASSWORD);
    expect(serialized).not.toContain(token);
  });

  it('issues 1h password reset tokens and resets the password while revoking sessions', async () => {
    const admin = await createActiveAdmin(pool);
    const session = await createAdminSession(pool, admin.id, {
      ip: '203.0.113.51',
      userAgent: 'vitest',
    });
    const before = Date.now();
    const issued = await issueAdminPasswordResetToken(pool, admin.id, systemActor);
    const ttlMs = issued.expiresAt.getTime() - before;
    expect(issued.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(ttlMs).toBeGreaterThan(0.9 * 3600 * 1000);
    expect(ttlMs).toBeLessThanOrEqual(3600 * 1000 + 5000);

    const tokenRows = await pool.query<{
      purpose: string;
      token_hash: string;
      consumed_at: Date | null;
    }>(
      `SELECT purpose, token_hash, consumed_at
         FROM one_time_tokens
        WHERE subject_id = $1 AND purpose = 'admin_password_reset'`,
      [admin.id],
    );
    expect(tokenRows.rows).toHaveLength(1);
    expect(tokenRows.rows[0]).toEqual({
      purpose: 'admin_password_reset',
      token_hash: sha256Hex(issued.token),
      consumed_at: null,
    });

    const issuedAudit = await listAudit(pool, {
      eventType: 'admin.password_reset_issued',
      targetId: admin.id,
    });
    expect(issuedAudit.items).toHaveLength(1);
    expect(JSON.stringify(issuedAudit.items)).not.toContain(issued.token);

    await expect(
      resetAdminPasswordByToken(pool, issued.token, 'short', systemActor),
    ).rejects.toBeInstanceOf(PasswordPolicyError);
    const unconsumed = await pool.query<{ consumed_at: Date | null }>(
      'SELECT consumed_at FROM one_time_tokens WHERE token_hash = $1',
      [sha256Hex(issued.token)],
    );
    expect(unconsumed.rows[0]?.consumed_at).toBeNull();

    const reset = await resetAdminPasswordByToken(
      pool,
      issued.token,
      OTHER_PASSWORD,
      systemActor,
    );
    expect(reset.status).toBe('active');
    expect(reset.failedLoginCount).toBe(0);
    expect(reset.lockedUntil).toBeNull();
    await expect(verifyPassword(reset.passwordHash!, PASSWORD)).resolves.toBe(false);
    await expect(verifyPassword(reset.passwordHash!, OTHER_PASSWORD)).resolves.toBe(true);

    await expect(
      resetAdminPasswordByToken(pool, issued.token, OTHER_PASSWORD, systemActor),
    ).rejects.toBeInstanceOf(InvalidOneTimeTokenError);

    await expect(getAdminSession(pool, session.token)).resolves.toBeNull();
    const revokedRow = await pool.query<{ revoked_at: Date | null }>(
      'SELECT revoked_at FROM admin_sessions WHERE id = $1',
      [session.sessionId],
    );
    expect(revokedRow.rows[0]?.revoked_at).not.toBeNull();

    const resetAudit = await listAudit(pool, {
      eventType: 'admin.password_reset',
      targetId: admin.id,
    });
    expect(resetAudit.items).toHaveLength(1);
    const serialized = JSON.stringify(resetAudit.items);
    expect(serialized).not.toContain(PASSWORD);
    expect(serialized).not.toContain(OTHER_PASSWORD);
    expect(serialized).not.toContain(issued.token);

    await expect(
      issueAdminPasswordResetToken(pool, randomUUID(), systemActor),
    ).rejects.toBeInstanceOf(AdminNotFoundError);
  });

  it('changes an admin password after verifying the current password and revokes all sessions', async () => {
    const admin = await createActiveAdmin(pool);
    const session = await createAdminSession(pool, admin.id, {
      ip: '203.0.113.52',
      userAgent: 'vitest',
    });

    await expect(
      changeAdminPassword(pool, admin.id, WRONG_PASSWORD, OTHER_PASSWORD, systemActor),
    ).rejects.toBeInstanceOf(InvalidCurrentPasswordError);
    await expect(
      changeAdminPassword(pool, admin.id, PASSWORD, 'short', systemActor),
    ).rejects.toBeInstanceOf(PasswordPolicyError);

    await changeAdminPassword(pool, admin.id, PASSWORD, OTHER_PASSWORD, systemActor);

    const admins = await listAdmins(pool);
    const updated = admins.find((item) => item.id === admin.id)!;
    await expect(verifyPassword(updated.passwordHash!, PASSWORD)).resolves.toBe(false);
    await expect(verifyPassword(updated.passwordHash!, OTHER_PASSWORD)).resolves.toBe(true);
    await expect(getAdminSession(pool, session.token)).resolves.toBeNull();

    const audit = await listAudit(pool, {
      eventType: 'admin.password_changed',
      targetId: admin.id,
    });
    expect(audit.items).toHaveLength(1);
    const serialized = JSON.stringify(audit.items);
    expect(serialized).not.toContain(PASSWORD);
    expect(serialized).not.toContain(OTHER_PASSWORD);

    await expect(
      changeAdminPassword(pool, randomUUID(), PASSWORD, OTHER_PASSWORD, systemActor),
    ).rejects.toBeInstanceOf(AdminNotFoundError);
  });

  it('authenticates an active admin, updates last_login_at, and writes a success audit', async () => {
    const admin = await createActiveAdmin(pool);
    const before = Date.now();

    const result = await authenticateAdmin(pool, {
      email: '  ROOT@Example.com ',
      password: PASSWORD,
      ip: '203.0.113.60',
      userAgent: 'admin-browser',
      requestId: 'req-admin-1',
    });

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.admin.id).toBe(admin.id);
    expect(result.admin.status).toBe('active');
    expect(result.admin.failedLoginCount).toBe(0);
    expect(result.admin.lockedUntil).toBeNull();
    expect(result.admin.lastLoginAt).toBeInstanceOf(Date);
    expect(result.admin.lastLoginAt!.getTime()).toBeGreaterThanOrEqual(before - 1000);
    expect(result.admin.lastLoginAt!.getTime()).toBeLessThanOrEqual(Date.now() + 1000);

    const sessions = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM admin_sessions',
    );
    expect(sessions.rows[0]?.count).toBe(0);

    const audit = await listAudit(pool, { eventType: 'admin.login' });
    expect(audit.items).toHaveLength(1);
    const event = audit.items[0]!;
    expect(event.result).toBe('success');
    expect(event.actorType).toBe('admin');
    expect(event.actorId).toBe(admin.id);
    expect(event.targetType).toBe('admin');
    expect(event.targetId).toBe(admin.id);
    expect(event.ip).toBe('203.0.113.60');
    expect(event.userAgent).toBe('admin-browser');
    expect(event.requestId).toBe('req-admin-1');
    expect(event.metadata).toEqual({ reason: 'success' });

    const serialized = JSON.stringify(audit.items);
    expect(serialized).not.toContain(PASSWORD);
    expect(serialized).not.toContain('root@example.com');
  });

  it('locks the admin after 5 failed attempts and rejects the correct password while locked', async () => {
    const admin = await createActiveAdmin(pool);
    const before = Date.now();

    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const result = await authenticateAdmin(pool, {
        email: admin.email,
        password: WRONG_PASSWORD,
        ip: '203.0.113.61',
      });
      expect(result).toEqual({ ok: false, reason: 'invalid_credentials' });
    }

    const locked = await pool.query<{
      status: string;
      failed_login_count: number;
      locked_until: Date | null;
      last_login_at: Date | null;
    }>(
      `SELECT status, failed_login_count, locked_until, last_login_at
         FROM admin_users WHERE id = $1`,
      [admin.id],
    );
    const row = locked.rows[0]!;
    expect(row.failed_login_count).toBe(5);
    expect(row.last_login_at).toBeNull();
    expect(row.locked_until).not.toBeNull();
    const lockedUntilMs = new Date(row.locked_until!).getTime();
    expect(lockedUntilMs).toBeGreaterThanOrEqual(before + 15 * 60_000 - 2000);
    expect(lockedUntilMs).toBeLessThanOrEqual(Date.now() + 15 * 60_000 + 2000);

    const sixth = await authenticateAdmin(pool, {
      email: admin.email,
      password: PASSWORD,
      ip: '203.0.113.61',
    });
    expect(sixth).toEqual({ ok: false, reason: 'locked' });

    const stillLocked = await pool.query<{ last_login_at: Date | null; failed_login_count: number }>(
      'SELECT last_login_at, failed_login_count FROM admin_users WHERE id = $1',
      [admin.id],
    );
    expect(stillLocked.rows[0]).toEqual({ last_login_at: null, failed_login_count: 5 });

    const audit = await listAudit(pool, { eventType: 'admin.login' });
    expect(audit.items).toHaveLength(6);
    expect(audit.items.filter((item) => item.result === 'failure')).toHaveLength(5);
    const lockedEvent = audit.items.find((item) => item.result === 'denied');
    expect(lockedEvent?.metadata).toEqual({ reason: 'locked' });
    expect(lockedEvent?.targetId).toBe(admin.id);
    expect(lockedEvent?.actorType).toBe('anonymous');
  });

  it('recovers a locked admin with the correct password once the lockout expires', async () => {
    const admin = await createActiveAdmin(pool);
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await authenticateAdmin(pool, {
        email: admin.email,
        password: WRONG_PASSWORD,
        ip: '203.0.113.62',
      });
    }
    await pool.query(
      `UPDATE admin_users SET locked_until = now() - interval '1 minute' WHERE id = $1`,
      [admin.id],
    );

    const result = await authenticateAdmin(pool, {
      email: admin.email,
      password: PASSWORD,
      ip: '203.0.113.62',
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.admin.failedLoginCount).toBe(0);
    expect(result.admin.lockedUntil).toBeNull();
    expect(result.admin.lastLoginAt).not.toBeNull();
  });

  it('re-locks an expired lock on the next wrong password when failures already reached the threshold', async () => {
    const admin = await createActiveAdmin(pool);
    await pool.query(
      `UPDATE admin_users
          SET failed_login_count = 5, locked_until = now() - interval '1 minute'
        WHERE id = $1`,
      [admin.id],
    );
    const before = Date.now();

    const result = await authenticateAdmin(pool, {
      email: admin.email,
      password: WRONG_PASSWORD,
      ip: '203.0.113.63',
    });
    expect(result).toEqual({ ok: false, reason: 'invalid_credentials' });

    const stored = await pool.query<{
      failed_login_count: number;
      locked_until: Date | null;
    }>('SELECT failed_login_count, locked_until FROM admin_users WHERE id = $1', [admin.id]);
    expect(stored.rows[0]?.failed_login_count).toBe(6);
    const reLockedUntil = new Date(stored.rows[0]!.locked_until!).getTime();
    expect(reLockedUntil).toBeGreaterThanOrEqual(before + 15 * 60_000 - 2000);
    expect(reLockedUntil).toBeLessThanOrEqual(Date.now() + 15 * 60_000 + 2000);
  });

  it('returns disabled for disabled and pending admins without recording login failures', async () => {
    const first = await createActiveAdmin(pool);
    const second = await addActiveAdmin(pool, adminActor(first.id));
    await setAdminDisabled(pool, second.id, true, adminActor(first.id));

    const disabledResult = await authenticateAdmin(pool, {
      email: second.email,
      password: PASSWORD,
      ip: '203.0.113.64',
    });
    expect(disabledResult).toEqual({ ok: false, reason: 'disabled' });

    const { admin: pending } = await createAdminUser(
      pool,
      { email: 'pending@example.com', displayName: 'Pending' },
      systemActor,
    );
    const pendingResult = await authenticateAdmin(pool, {
      email: pending.email,
      password: PASSWORD,
      ip: '203.0.113.64',
    });
    expect(pendingResult).toEqual({ ok: false, reason: 'disabled' });

    const failures = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM login_failures',
    );
    expect(failures.rows[0]?.count).toBe(0);

    const audit = await listAudit(pool, { eventType: 'admin.login' });
    expect(audit.items).toHaveLength(2);
    expect(audit.items.every((item) => item.result === 'denied')).toBe(true);
    expect(
      audit.items.every((item) => (item.metadata as { reason?: string }).reason === 'disabled'),
    ).toBe(true);
  });

  it('returns invalid_credentials for an unknown admin email and records a hashed failure', async () => {
    const result = await authenticateAdmin(pool, {
      email: '  Nobody@Example.com ',
      password: WRONG_PASSWORD,
      ip: '203.0.113.65',
    });
    expect(result).toEqual({ ok: false, reason: 'invalid_credentials' });

    const rows = await pool.query<{ identifier_hash: string; ip: string | null }>(
      'SELECT identifier_hash, ip FROM login_failures',
    );
    expect(rows.rows).toHaveLength(1);
    expect(rows.rows[0]).toEqual({
      identifier_hash: identifierHash('nobody@example.com'),
      ip: '203.0.113.65',
    });

    const audit = await listAudit(pool, { eventType: 'admin.login' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.result).toBe('failure');
    expect(audit.items[0]?.actorType).toBe('anonymous');
    expect(audit.items[0]?.targetId).toBeNull();
    expect(audit.items[0]?.metadata).toEqual({ reason: 'invalid_credentials' });
    const serialized = JSON.stringify(audit.items);
    expect(serialized).not.toContain(WRONG_PASSWORD);
    expect(serialized).not.toContain('nobody@example.com');
  });

  it('rate limits admin login attempts per IP after 20 failures in the window', async () => {
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const result = await authenticateAdmin(pool, {
        email: `unknown-${attempt}@example.com`,
        password: WRONG_PASSWORD,
        ip: '198.51.100.40',
      });
      expect(result).toEqual({ ok: false, reason: 'invalid_credentials' });
    }

    const admin = await createActiveAdmin(pool, 'limited@example.com');
    const limited = await authenticateAdmin(pool, {
      email: admin.email,
      password: PASSWORD,
      ip: '198.51.100.40',
    });
    expect(limited).toEqual({ ok: false, reason: 'rate_limited' });

    const failures = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM login_failures',
    );
    expect(failures.rows[0]?.count).toBe(20);

    const audit = await listAudit(pool, { eventType: 'admin.login', result: 'denied' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.metadata).toEqual({ reason: 'rate_limited' });

    const otherIp = await authenticateAdmin(pool, {
      email: admin.email,
      password: PASSWORD,
      ip: '198.51.100.41',
    });
    expect(otherIp.ok).toBe(true);
  });

  it('prevents disabling the last active super admin and allows disabling when another active exists', async () => {
    const first = await createActiveAdmin(pool);

    await expect(setAdminDisabled(pool, first.id, true, systemActor)).rejects.toBeInstanceOf(
      LastAdminError,
    );
    expect((await listAdmins(pool)).find((item) => item.id === first.id)?.status).toBe('active');

    const { admin: pending } = await createAdminUser(
      pool,
      { email: 'pending@example.com' },
      systemActor,
    );
    expect(pending.status).toBe('pending_activation');
    await expect(setAdminDisabled(pool, first.id, true, systemActor)).rejects.toBeInstanceOf(
      LastAdminError,
    );

    const second = await addActiveAdmin(pool, adminActor(first.id));
    const disabled = await setAdminDisabled(pool, first.id, true, adminActor(second.id));
    expect(disabled.status).toBe('disabled');

    const disabledAudit = await listAudit(pool, {
      eventType: 'admin.disabled',
      targetId: first.id,
    });
    expect(disabledAudit.items).toHaveLength(1);
    expect(disabledAudit.items[0]?.actorId).toBe(second.id);
    expect(disabledAudit.items[0]?.metadata).toMatchObject({ status: 'disabled' });

    await expect(setAdminDisabled(pool, second.id, true, systemActor)).rejects.toBeInstanceOf(
      LastAdminError,
    );
    expect((await listAdmins(pool)).find((item) => item.id === second.id)?.status).toBe('active');

    const enabled = await setAdminDisabled(pool, first.id, false, systemActor);
    expect(enabled.status).toBe('active');
    const enabledAudit = await listAudit(pool, {
      eventType: 'admin.enabled',
      targetId: first.id,
    });
    expect(enabledAudit.items).toHaveLength(1);

    await expect(
      setAdminDisabled(pool, randomUUID(), true, systemActor),
    ).rejects.toBeInstanceOf(AdminNotFoundError);
  });

  it('rejects disabling a pending_activation admin and keeps its activation token usable', async () => {
    const { admin, token } = await bootstrapFirstAdmin(pool, 'pending@example.com', systemActor);

    await expect(setAdminDisabled(pool, admin.id, true, systemActor)).rejects.toBeInstanceOf(
      AdminStateError,
    );
    let current = (await listAdmins(pool)).find((item) => item.id === admin.id);
    expect(current?.status).toBe('pending_activation');
    expect(current?.passwordHash).toBeNull();

    await expect(setAdminDisabled(pool, admin.id, false, systemActor)).rejects.toBeInstanceOf(
      AdminStateError,
    );
    current = (await listAdmins(pool)).find((item) => item.id === admin.id);
    expect(current?.status).toBe('pending_activation');
    expect(current?.passwordHash).toBeNull();

    const activated = await activateAdminWithToken(pool, token, PASSWORD, systemActor);
    expect(activated.status).toBe('active');
  });

  it('refuses to enable passwordless disabled admins and never counts passwordless admins as last-admin backups', async () => {
    const active = await createActiveAdmin(pool);

    const { admin: legacyDisabled } = await createAdminUser(
      pool,
      { email: 'legacy-disabled@example.com' },
      systemActor,
    );
    await pool.query(
      `UPDATE admin_users SET status = 'disabled', password_hash = NULL WHERE id = $1`,
      [legacyDisabled.id],
    );
    await expect(
      setAdminDisabled(pool, legacyDisabled.id, false, systemActor),
    ).rejects.toBeInstanceOf(AdminStateError);
    expect((await listAdmins(pool)).find((item) => item.id === legacyDisabled.id)?.status).toBe(
      'disabled',
    );

    const { admin: legacyNullActive } = await createAdminUser(
      pool,
      { email: 'legacy-null-active@example.com' },
      systemActor,
    );
    await pool.query(
      `UPDATE admin_users SET status = 'active', password_hash = NULL WHERE id = $1`,
      [legacyNullActive.id],
    );

    await expect(setAdminDisabled(pool, active.id, true, systemActor)).rejects.toBeInstanceOf(
      LastAdminError,
    );
    expect((await listAdmins(pool)).find((item) => item.id === active.id)?.status).toBe('active');

    const second = await addActiveAdmin(pool, adminActor(active.id));
    const disabled = await setAdminDisabled(pool, active.id, true, adminActor(second.id));
    expect(disabled.status).toBe('disabled');
    const enabled = await setAdminDisabled(pool, active.id, false, adminActor(second.id));
    expect(enabled.status).toBe('active');
  });

  it('disabling an admin revokes their active sessions', async () => {
    const first = await createActiveAdmin(pool);
    const second = await addActiveAdmin(pool, adminActor(first.id));
    const session = await createAdminSession(pool, second.id, {
      ip: '203.0.113.66',
      userAgent: 'vitest',
    });

    await setAdminDisabled(pool, second.id, true, adminActor(first.id));

    await expect(getAdminSession(pool, session.token)).resolves.toBeNull();
    const revokedRow = await pool.query<{ revoked_at: Date | null }>(
      'SELECT revoked_at FROM admin_sessions WHERE id = $1',
      [session.sessionId],
    );
    expect(revokedRow.rows[0]?.revoked_at).not.toBeNull();
    const revokedAudit = await listAudit(pool, {
      eventType: 'admin.session.revoked',
      targetId: session.sessionId,
    });
    expect(revokedAudit.items).toHaveLength(1);
  });
});
