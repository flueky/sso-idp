import { createHash } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import {
  activateUser,
  createUser,
  issueUserActivationToken,
  setUserStatus,
  softDeleteUser,
} from '../../src/modules/accounts/users.js';
import { authenticateUser } from '../../src/modules/accounts/authenticate.js';
import {
  countRecentFailures,
  identifierHash,
  recordLoginFailure,
} from '../../src/modules/accounts/throttle.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const passwordCheckCounters = vi.hoisted(() => ({ verify: 0, dummy: 0 }));

vi.mock('../../src/modules/accounts/password.js', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../src/modules/accounts/password.js')>();
  return {
    ...actual,
    verifyPassword: async (hashValue: string, password: string): Promise<boolean> => {
      passwordCheckCounters.verify += 1;
      return actual.verifyPassword(hashValue, password);
    },
    dummyVerifyPassword: async (password: string): Promise<void> => {
      passwordCheckCounters.dummy += 1;
      return actual.dummyVerifyPassword(password);
    },
  };
});

const systemActor: AuditActor = { type: 'system', id: null };
const TEST_PASSWORD = 'Correct-Password-123';
const WRONG_PASSWORD = 'Wrong-Password-456';

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

async function createActiveUser(
  pool: Pool,
  email = 'alice@example.com',
  password = TEST_PASSWORD,
) {
  const user = await createUser(pool, { email, displayName: 'Alice' }, systemActor);
  const { token } = await issueUserActivationToken(pool, user.id, systemActor);
  return activateUser(pool, token, password, systemActor);
}

async function waitForBlockedUserUpdate(pool: Pool, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const result = await pool.query<{ count: number }>(
      `SELECT count(*)::int AS count
         FROM pg_stat_activity
        WHERE datname = current_database()
          AND wait_event_type = 'Lock'
          AND query ILIKE '%FOR UPDATE%'`,
    );
    if ((result.rows[0]?.count ?? 0) > 0) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error('timed out waiting for authenticateUser to block on the users row lock');
}

describe('login throttle', () => {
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

  it('hashes identifiers with SHA-256 as lowercase hex', () => {
    const value = 'Alice@Example.com';
    const hashed = identifierHash(value);
    expect(hashed).toBe(sha256Hex(value));
    expect(hashed).toMatch(/^[0-9a-f]{64}$/);
  });

  it('records failures and counts them within the requested window', async () => {
    const now = new Date('2026-01-01T12:00:00.000Z');
    const aliceHash = identifierHash('alice@example.com');
    const bobHash = identifierHash('bob@example.com');

    await recordLoginFailure(pool, {
      ip: '203.0.113.7',
      identifierHash: aliceHash,
      now: new Date(now.getTime() - 20 * 60_000),
    });
    await recordLoginFailure(pool, {
      ip: '203.0.113.7',
      identifierHash: aliceHash,
      now: new Date(now.getTime() - 5 * 60_000),
    });
    await recordLoginFailure(pool, {
      ip: '203.0.113.7',
      identifierHash: bobHash,
      now: new Date(now.getTime() - 1 * 60_000),
    });
    await recordLoginFailure(pool, {
      ip: '203.0.113.8',
      identifierHash: aliceHash,
      now: new Date(now.getTime() - 1 * 60_000),
    });

    const counts = await countRecentFailures(pool, {
      ip: '203.0.113.7',
      identifierHash: aliceHash,
      windowMinutes: 15,
      now,
    });
    expect(counts).toEqual({ byIp: 2, byIdentifier: 2 });

    const stored = await pool.query<{ identifier_hash: string; ip: string | null }>(
      'SELECT identifier_hash, ip FROM login_failures',
    );
    expect(stored.rows).toHaveLength(4);
    expect(stored.rows.every((row) => /^[0-9a-f]{64}$/.test(row.identifier_hash))).toBe(true);
    expect(JSON.stringify(stored.rows)).not.toContain('alice@example.com');
  });

  it('counts zero IP failures when the IP is null', async () => {
    const now = new Date('2026-01-01T12:00:00.000Z');
    const aliceHash = identifierHash('alice@example.com');
    await recordLoginFailure(pool, { ip: null, identifierHash: aliceHash, now });

    const counts = await countRecentFailures(pool, {
      ip: null,
      identifierHash: aliceHash,
      windowMinutes: 15,
      now,
    });
    expect(counts).toEqual({ byIp: 0, byIdentifier: 1 });
  });
});

describe('authenticateUser', () => {
  let pool: Pool;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    passwordCheckCounters.verify = 0;
    passwordCheckCounters.dummy = 0;
  });

  afterEach(async () => {
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('authenticates an active user, updates last_login_at, and writes a success audit', async () => {
    const user = await createActiveUser(pool);
    const before = Date.now();

    const result = await authenticateUser(pool, {
      email: '  ALICE@example.com ',
      password: TEST_PASSWORD,
      ip: '203.0.113.10',
      userAgent: 'vitest-agent',
      requestId: 'req-login-1',
    });

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.user.id).toBe(user.id);
    expect(result.user.status).toBe('active');
    expect(result.user.failedLoginCount).toBe(0);
    expect(result.user.lockedUntil).toBeNull();
    expect(result.user.lastLoginAt).not.toBeNull();
    const lastLoginAt = result.user.lastLoginAt?.getTime() ?? 0;
    expect(lastLoginAt).toBeGreaterThanOrEqual(before - 1000);
    expect(lastLoginAt).toBeLessThanOrEqual(Date.now() + 1000);

    const sessions = await pool.query<{ users: number; portals: number }>(
      `SELECT (SELECT count(*)::int FROM user_sessions) AS users,
              (SELECT count(*)::int FROM portal_sessions) AS portals`,
    );
    expect(sessions.rows[0]).toEqual({ users: 0, portals: 0 });

    const audit = await listAudit(pool, { eventType: 'user.login' });
    expect(audit.items).toHaveLength(1);
    const event = audit.items[0]!;
    expect(event.result).toBe('success');
    expect(event.actorType).toBe('user');
    expect(event.actorId).toBe(user.id);
    expect(event.targetType).toBe('user');
    expect(event.targetId).toBe(user.id);
    expect(event.ip).toBe('203.0.113.10');
    expect(event.userAgent).toBe('vitest-agent');
    expect(event.requestId).toBe('req-login-1');
    expect(event.metadata).toEqual({ reason: 'success' });
  });

  it('locks the account after 5 failed attempts and rejects the correct password while locked', async () => {
    const user = await createActiveUser(pool);
    const before = Date.now();

    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const result = await authenticateUser(pool, {
        email: user.email,
        password: WRONG_PASSWORD,
        ip: '203.0.113.11',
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
         FROM users WHERE id = $1`,
      [user.id],
    );
    const row = locked.rows[0]!;
    expect(row.status).toBe('locked');
    expect(row.failed_login_count).toBe(5);
    expect(row.last_login_at).toBeNull();
    expect(row.locked_until).not.toBeNull();
    const lockedUntilMs = new Date(row.locked_until!).getTime();
    const expectedMin = before + 15 * 60_000 - 2000;
    const expectedMax = Date.now() + 15 * 60_000 + 2000;
    expect(lockedUntilMs).toBeGreaterThanOrEqual(expectedMin);
    expect(lockedUntilMs).toBeLessThanOrEqual(expectedMax);

    const sixth = await authenticateUser(pool, {
      email: user.email,
      password: TEST_PASSWORD,
      ip: '203.0.113.11',
    });
    expect(sixth).toEqual({ ok: false, reason: 'locked' });

    const stillLocked = await pool.query<{ status: string; last_login_at: Date | null }>(
      'SELECT status, last_login_at FROM users WHERE id = $1',
      [user.id],
    );
    expect(stillLocked.rows[0]?.status).toBe('locked');
    expect(stillLocked.rows[0]?.last_login_at).toBeNull();

    const audit = await listAudit(pool, { eventType: 'user.login' });
    expect(audit.items).toHaveLength(6);
    const results = audit.items.map((item) => item.result).sort();
    expect(results.filter((value) => value === 'failure')).toHaveLength(5);
    expect(results.filter((value) => value === 'denied')).toHaveLength(1);
    const lockedEvent = audit.items.find((item) => item.result === 'denied');
    expect(lockedEvent?.metadata).toEqual({ reason: 'locked' });
    expect(lockedEvent?.targetId).toBe(user.id);
    expect(lockedEvent?.actorType).toBe('anonymous');
  });

  it('recovers a locked account with the correct password once the lockout expires', async () => {
    const user = await createActiveUser(pool);
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await authenticateUser(pool, {
        email: user.email,
        password: WRONG_PASSWORD,
        ip: '203.0.113.12',
      });
    }

    await pool.query(
      `UPDATE users SET locked_until = now() - interval '1 minute' WHERE id = $1`,
      [user.id],
    );

    const result = await authenticateUser(pool, {
      email: user.email,
      password: TEST_PASSWORD,
      ip: '203.0.113.12',
    });

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.user.status).toBe('active');
    expect(result.user.failedLoginCount).toBe(0);
    expect(result.user.lockedUntil).toBeNull();
    expect(result.user.lastLoginAt).not.toBeNull();

    const stored = await pool.query<{
      status: string;
      failed_login_count: number;
      locked_until: Date | null;
    }>('SELECT status, failed_login_count, locked_until FROM users WHERE id = $1', [user.id]);
    expect(stored.rows[0]).toEqual({
      status: 'active',
      failed_login_count: 0,
      locked_until: null,
    });
  });

  it('expires a lock without extending it until failures reach the threshold, then re-locks', async () => {
    const user = await createActiveUser(pool);
    const expiredAt = new Date(Date.now() - 5 * 60_000);
    await pool.query(
      `UPDATE users
          SET status = 'locked', failed_login_count = 3, locked_until = $2
        WHERE id = $1`,
      [user.id, expiredAt],
    );

    const first = await authenticateUser(pool, {
      email: user.email,
      password: WRONG_PASSWORD,
      ip: '203.0.113.13',
    });
    expect(first).toEqual({ ok: false, reason: 'invalid_credentials' });

    const afterFirst = await pool.query<{
      status: string;
      failed_login_count: number;
      locked_until: Date | null;
    }>('SELECT status, failed_login_count, locked_until FROM users WHERE id = $1', [user.id]);
    expect(afterFirst.rows[0]?.status).toBe('locked');
    expect(afterFirst.rows[0]?.failed_login_count).toBe(4);
    expect(new Date(afterFirst.rows[0]!.locked_until!).getTime()).toBe(expiredAt.getTime());

    const beforeSecond = Date.now();
    const second = await authenticateUser(pool, {
      email: user.email,
      password: WRONG_PASSWORD,
      ip: '203.0.113.13',
    });
    expect(second).toEqual({ ok: false, reason: 'invalid_credentials' });

    const afterSecond = await pool.query<{
      status: string;
      failed_login_count: number;
      locked_until: Date | null;
    }>('SELECT status, failed_login_count, locked_until FROM users WHERE id = $1', [user.id]);
    expect(afterSecond.rows[0]?.status).toBe('locked');
    expect(afterSecond.rows[0]?.failed_login_count).toBe(5);
    const reLockedUntil = new Date(afterSecond.rows[0]!.locked_until!).getTime();
    expect(reLockedUntil).toBeGreaterThanOrEqual(beforeSecond + 15 * 60_000 - 2000);
    expect(reLockedUntil).toBeLessThanOrEqual(Date.now() + 15 * 60_000 + 2000);
  });

  it('re-locks an expired lock on the next wrong password when failures already reached the threshold', async () => {
    const user = await createActiveUser(pool);
    await pool.query(
      `UPDATE users
          SET status = 'locked', failed_login_count = 5,
              locked_until = now() - interval '1 minute'
        WHERE id = $1`,
      [user.id],
    );
    const before = Date.now();

    const result = await authenticateUser(pool, {
      email: user.email,
      password: WRONG_PASSWORD,
      ip: '203.0.113.19',
    });
    expect(result).toEqual({ ok: false, reason: 'invalid_credentials' });

    const stored = await pool.query<{
      status: string;
      failed_login_count: number;
      locked_until: Date | null;
    }>('SELECT status, failed_login_count, locked_until FROM users WHERE id = $1', [user.id]);
    expect(stored.rows[0]?.status).toBe('locked');
    expect(stored.rows[0]?.failed_login_count).toBe(6);
    const reLockedUntil = new Date(stored.rows[0]!.locked_until!).getTime();
    expect(reLockedUntil).toBeGreaterThanOrEqual(before + 15 * 60_000 - 2000);
    expect(reLockedUntil).toBeLessThanOrEqual(Date.now() + 15 * 60_000 + 2000);
  });

  it('returns disabled for a disabled user without recording a password failure', async () => {
    const user = await createActiveUser(pool);
    await setUserStatus(pool, user.id, 'disabled', systemActor);

    const result = await authenticateUser(pool, {
      email: user.email,
      password: TEST_PASSWORD,
      ip: '203.0.113.14',
    });
    expect(result).toEqual({ ok: false, reason: 'disabled' });

    const stored = await pool.query<{ status: string; failed_login_count: number }>(
      'SELECT status, failed_login_count FROM users WHERE id = $1',
      [user.id],
    );
    expect(stored.rows[0]).toEqual({ status: 'disabled', failed_login_count: 0 });

    const failures = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM login_failures',
    );
    expect(failures.rows[0]?.count).toBe(0);

    const audit = await listAudit(pool, { eventType: 'user.login' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.result).toBe('denied');
    expect(audit.items[0]?.targetId).toBe(user.id);
    expect(audit.items[0]?.metadata).toEqual({ reason: 'disabled' });
  });

  it('returns disabled for a soft-deleted user', async () => {
    const user = await createActiveUser(pool);
    await softDeleteUser(pool, user.id, systemActor);

    const result = await authenticateUser(pool, {
      email: user.email,
      password: TEST_PASSWORD,
      ip: '203.0.113.15',
    });
    expect(result).toEqual({ ok: false, reason: 'disabled' });

    const failures = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM login_failures',
    );
    expect(failures.rows[0]?.count).toBe(0);
  });

  it('returns disabled for a pending activation account', async () => {
    const user = await createUser(pool, { email: 'pending@example.com', displayName: 'Pending' }, systemActor);

    const result = await authenticateUser(pool, {
      email: user.email,
      password: TEST_PASSWORD,
      ip: '203.0.113.16',
    });
    expect(result).toEqual({ ok: false, reason: 'disabled' });
  });

  it('runs an equivalent password hash check for disabled, locked, and unknown accounts', async () => {
    const disabledUser = await createActiveUser(pool, 'disabled@example.com');
    await setUserStatus(pool, disabledUser.id, 'disabled', systemActor);
    passwordCheckCounters.verify = 0;
    passwordCheckCounters.dummy = 0;

    const disabledResult = await authenticateUser(pool, {
      email: disabledUser.email,
      password: TEST_PASSWORD,
      ip: '203.0.113.22',
    });
    expect(disabledResult).toEqual({ ok: false, reason: 'disabled' });
    expect(passwordCheckCounters.verify).toBe(1);
    expect(passwordCheckCounters.dummy).toBe(0);

    const lockedUser = await createActiveUser(pool, 'locked@example.com');
    await pool.query(
      `UPDATE users
          SET status = 'locked', failed_login_count = 5,
              locked_until = now() + interval '15 minutes'
        WHERE id = $1`,
      [lockedUser.id],
    );
    passwordCheckCounters.verify = 0;
    passwordCheckCounters.dummy = 0;

    const lockedResult = await authenticateUser(pool, {
      email: lockedUser.email,
      password: TEST_PASSWORD,
      ip: '203.0.113.22',
    });
    expect(lockedResult).toEqual({ ok: false, reason: 'locked' });
    expect(passwordCheckCounters.verify).toBe(1);
    expect(passwordCheckCounters.dummy).toBe(0);

    passwordCheckCounters.verify = 0;
    passwordCheckCounters.dummy = 0;
    const unknownResult = await authenticateUser(pool, {
      email: 'no-such-user@example.com',
      password: TEST_PASSWORD,
      ip: '203.0.113.22',
    });
    expect(unknownResult).toEqual({ ok: false, reason: 'invalid_credentials' });
    expect(passwordCheckCounters.dummy).toBe(1);
    expect(passwordCheckCounters.verify).toBe(0);
  });

  it('rejects a correct password when the account is disabled concurrently', async () => {
    const user = await createActiveUser(pool);
    const holder = await pool.connect();
    let committed = false;
    try {
      await holder.query('BEGIN');
      await holder.query(
        `UPDATE users SET status = 'disabled', updated_at = now() WHERE id = $1`,
        [user.id],
      );

      const pending = authenticateUser(pool, {
        email: user.email,
        password: TEST_PASSWORD,
        ip: '203.0.113.30',
      });
      await waitForBlockedUserUpdate(pool);
      await holder.query('COMMIT');
      committed = true;

      const result = await pending;
      expect(result).toEqual({ ok: false, reason: 'disabled' });
    } finally {
      if (!committed) {
        await holder.query('ROLLBACK');
      }
      holder.release();
    }

    const stored = await pool.query<{
      status: string;
      last_login_at: Date | null;
      failed_login_count: number;
    }>('SELECT status, last_login_at, failed_login_count FROM users WHERE id = $1', [user.id]);
    expect(stored.rows[0]).toEqual({
      status: 'disabled',
      last_login_at: null,
      failed_login_count: 0,
    });

    const audit = await listAudit(pool, { eventType: 'user.login' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.result).toBe('denied');
    expect(audit.items[0]?.metadata).toEqual({ reason: 'disabled' });
  });

  it('rejects a correct password when the account is locked concurrently', async () => {
    const user = await createActiveUser(pool);
    const holder = await pool.connect();
    let committed = false;
    try {
      await holder.query('BEGIN');
      await holder.query(
        `UPDATE users
            SET status = 'locked', failed_login_count = 5,
                locked_until = now() + interval '15 minutes', updated_at = now()
          WHERE id = $1`,
        [user.id],
      );

      const pending = authenticateUser(pool, {
        email: user.email,
        password: TEST_PASSWORD,
        ip: '203.0.113.31',
      });
      await waitForBlockedUserUpdate(pool);
      await holder.query('COMMIT');
      committed = true;

      const result = await pending;
      expect(result).toEqual({ ok: false, reason: 'locked' });
    } finally {
      if (!committed) {
        await holder.query('ROLLBACK');
      }
      holder.release();
    }

    const stored = await pool.query<{
      status: string;
      last_login_at: Date | null;
      failed_login_count: number;
      locked_until: Date | null;
    }>(
      `SELECT status, last_login_at, failed_login_count, locked_until
         FROM users WHERE id = $1`,
      [user.id],
    );
    expect(stored.rows[0]?.status).toBe('locked');
    expect(stored.rows[0]?.last_login_at).toBeNull();
    expect(stored.rows[0]?.failed_login_count).toBe(5);
    expect(stored.rows[0]?.locked_until).not.toBeNull();

    const audit = await listAudit(pool, { eventType: 'user.login' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.result).toBe('denied');
    expect(audit.items[0]?.metadata).toEqual({ reason: 'locked' });
  });

  it('returns invalid_credentials for an unknown email and records a hashed failure', async () => {
    const result = await authenticateUser(pool, {
      email: 'nobody@example.com',
      password: WRONG_PASSWORD,
      ip: '203.0.113.17',
    });
    expect(result).toEqual({ ok: false, reason: 'invalid_credentials' });

    const rows = await pool.query<{ identifier_hash: string; ip: string | null }>(
      'SELECT identifier_hash, ip FROM login_failures',
    );
    expect(rows.rows).toHaveLength(1);
    expect(rows.rows[0]).toEqual({
      identifier_hash: identifierHash('nobody@example.com'),
      ip: '203.0.113.17',
    });

    const audit = await listAudit(pool, { eventType: 'user.login' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.result).toBe('failure');
    expect(audit.items[0]?.actorType).toBe('anonymous');
    expect(audit.items[0]?.targetId).toBeNull();
    expect(audit.items[0]?.metadata).toEqual({ reason: 'invalid_credentials' });
  });

  it('rate limits an IP after 20 failures in the window', async () => {
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const result = await authenticateUser(pool, {
        email: `unknown-${attempt}@example.com`,
        password: WRONG_PASSWORD,
        ip: '198.51.100.20',
      });
      expect(result).toEqual({ ok: false, reason: 'invalid_credentials' });
    }

    const user = await createActiveUser(pool);
    const limited = await authenticateUser(pool, {
      email: user.email,
      password: TEST_PASSWORD,
      ip: '198.51.100.20',
    });
    expect(limited).toEqual({ ok: false, reason: 'rate_limited' });

    const unknownLimited = await authenticateUser(pool, {
      email: 'another-unknown@example.com',
      password: WRONG_PASSWORD,
      ip: '198.51.100.20',
    });
    expect(unknownLimited).toEqual({ ok: false, reason: 'rate_limited' });

    const failures = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM login_failures',
    );
    expect(failures.rows[0]?.count).toBe(20);

    const audit = await listAudit(pool, { eventType: 'user.login', result: 'denied' });
    expect(audit.items).toHaveLength(2);
    expect(audit.items.every((item) => (item.metadata as { reason?: string }).reason === 'rate_limited')).toBe(
      true,
    );

    const otherIp = await authenticateUser(pool, {
      email: user.email,
      password: TEST_PASSWORD,
      ip: '198.51.100.21',
    });
    expect(otherIp.ok).toBe(true);
  });

  it('never stores plaintext passwords or raw emails in login audit metadata', async () => {
    const user = await createActiveUser(pool);

    await authenticateUser(pool, {
      email: user.email,
      password: TEST_PASSWORD,
      ip: '203.0.113.18',
    });
    await authenticateUser(pool, {
      email: user.email,
      password: WRONG_PASSWORD,
      ip: '203.0.113.18',
    });
    await authenticateUser(pool, {
      email: 'unknown-raw@example.com',
      password: WRONG_PASSWORD,
      ip: '203.0.113.18',
    });

    const rows = await pool.query<{ metadata: Record<string, unknown>; result: string }>(
      `SELECT metadata, result FROM audit_events WHERE event_type = 'user.login'`,
    );
    expect(rows.rows).toHaveLength(3);
    for (const row of rows.rows) {
      expect(Object.keys(row.metadata)).toEqual(['reason']);
    }
    const serialized = JSON.stringify(rows.rows);
    expect(serialized).not.toContain(TEST_PASSWORD);
    expect(serialized).not.toContain(WRONG_PASSWORD);
    expect(serialized).not.toContain('alice@example.com');
    expect(serialized).not.toContain('unknown-raw@example.com');
  });
});
