import { createHash } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  AdminStateError,
  activateAdminWithToken,
  bootstrapFirstAdmin,
} from '../../src/modules/admins/service.js';
import {
  createAdminSession,
  getAdminSession,
  revokeAdminSession,
  revokeAllAdminSessions,
} from '../../src/modules/admins/sessions.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const systemActor: AuditActor = { type: 'system', id: null };
const PASSWORD = 'Admin-Password-123456';
const IDLE_MS = 1800 * 1000;
const ABSOLUTE_MS = 28800 * 1000;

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

async function createActiveAdmin(pool: Pool) {
  const { token } = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);
  return activateAdminWithToken(pool, token, PASSWORD, systemActor);
}

const T0 = new Date('2026-12-21T00:00:00.000Z');

function at(offsetMs: number): Date {
  return new Date(T0.getTime() + offsetMs);
}

describe('admin sessions', () => {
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

  it('creates a 32-byte base64url session token and stores only its SHA-256 hash', async () => {
    const admin = await createActiveAdmin(pool);
    const session = await createAdminSession(
      pool,
      admin.id,
      { ip: '203.0.113.70', userAgent: 'UA/1', requestId: 'req-sess-1' },
      T0,
    );

    expect(session.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(session.token, 'base64url')).toHaveLength(32);
    expect(session.sessionId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    expect(session.expiresAt.toISOString()).toBe(at(ABSOLUTE_MS).toISOString());

    const rows = await pool.query<{
      id: string;
      organization_id: string;
      admin_id: string;
      token_hash: string;
      created_at: Date;
      last_seen_at: Date;
      expires_at: Date;
      revoked_at: Date | null;
      ip: string | null;
      user_agent: string | null;
    }>(
      `SELECT id, organization_id, admin_id, token_hash, created_at, last_seen_at,
              expires_at, revoked_at, ip, user_agent
         FROM admin_sessions`,
    );
    expect(rows.rows).toHaveLength(1);
    const row = rows.rows[0]!;
    expect(row.id).toBe(session.sessionId);
    expect(row.organization_id).toBe('default');
    expect(row.admin_id).toBe(admin.id);
    expect(row.token_hash).toBe(sha256Hex(session.token));
    expect(row.token_hash).not.toBe(session.token);
    expect(row.created_at.toISOString()).toBe(T0.toISOString());
    expect(row.last_seen_at.toISOString()).toBe(T0.toISOString());
    expect(row.expires_at.toISOString()).toBe(at(ABSOLUTE_MS).toISOString());
    expect(row.revoked_at).toBeNull();
    expect(row.ip).toBe('203.0.113.70');
    expect(row.user_agent).toBe('UA/1');
    expect(JSON.stringify(row)).not.toContain(session.token);

    const rawRows = await pool.query<{ row: string }>(
      'SELECT row_to_json(admin_sessions)::text AS row FROM admin_sessions',
    );
    expect(rawRows.rows[0]?.row).not.toContain(session.token);
  });

  it('returns the admin for a valid session and advances last_seen_at', async () => {
    const admin = await createActiveAdmin(pool);
    const session = await createAdminSession(
      pool,
      admin.id,
      { ip: '203.0.113.71', userAgent: 'UA/2' },
      T0,
    );
    const later = at(10 * 60 * 1000);

    const resolved = await getAdminSession(pool, session.token, later);
    expect(resolved).not.toBeNull();
    expect(resolved?.admin.id).toBe(admin.id);
    expect(resolved?.admin.email).toBe('root@example.com');
    expect(resolved?.admin.status).toBe('active');
    expect(resolved?.sessionId).toBe(session.sessionId);

    const stored = await pool.query<{ last_seen_at: Date }>(
      'SELECT last_seen_at FROM admin_sessions WHERE id = $1',
      [session.sessionId],
    );
    expect(stored.rows[0]?.last_seen_at.toISOString()).toBe(later.toISOString());

    await expect(getAdminSession(pool, 'unknown-token', later)).resolves.toBeNull();
  });

  it('expires an idle session after 30 minutes without advancing last_seen_at', async () => {
    const admin = await createActiveAdmin(pool);
    const active = await createAdminSession(
      pool,
      admin.id,
      { ip: '203.0.113.72', userAgent: 'UA/3' },
      T0,
    );
    const expired = await createAdminSession(
      pool,
      admin.id,
      { ip: '203.0.113.72', userAgent: 'UA/3' },
      T0,
    );

    const stillActive = await getAdminSession(pool, active.token, at(IDLE_MS - 1000));
    expect(stillActive).not.toBeNull();

    const idleResult = await getAdminSession(pool, expired.token, at(IDLE_MS + 1000));
    expect(idleResult).toBeNull();
    const stored = await pool.query<{ last_seen_at: Date }>(
      'SELECT last_seen_at FROM admin_sessions WHERE id = $1',
      [expired.sessionId],
    );
    expect(stored.rows[0]?.last_seen_at.toISOString()).toBe(T0.toISOString());

    // A successful lookup refreshes the idle deadline, but only until the absolute cap.
    const refreshedAt = at(IDLE_MS + 2000);
    expect(await getAdminSession(pool, active.token, refreshedAt)).not.toBeNull();
    const expiredByAbsolute = await getAdminSession(
      pool,
      active.token,
      at(ABSOLUTE_MS + 1000),
    );
    expect(expiredByAbsolute).toBeNull();
  });

  it('expires a session at the absolute 8-hour cap even when recently seen', async () => {
    const admin = await createActiveAdmin(pool);
    const session = await createAdminSession(
      pool,
      admin.id,
      { ip: '203.0.113.73', userAgent: 'UA/4' },
      T0,
    );
    const recent = at(ABSOLUTE_MS - 1000);
    await pool.query('UPDATE admin_sessions SET last_seen_at = $2 WHERE id = $1', [
      session.sessionId,
      recent,
    ]);

    const result = await getAdminSession(pool, session.token, at(ABSOLUTE_MS + 1));
    expect(result).toBeNull();

    const stored = await pool.query<{ last_seen_at: Date }>(
      'SELECT last_seen_at FROM admin_sessions WHERE id = $1',
      [session.sessionId],
    );
    expect(stored.rows[0]?.last_seen_at.toISOString()).toBe(recent.toISOString());
  });

  it('rejects passwordless admins when creating or resolving sessions', async () => {
    const admin = await createActiveAdmin(pool);
    const session = await createAdminSession(
      pool,
      admin.id,
      { ip: '203.0.113.77', userAgent: 'UA/8' },
      T0,
    );
    await pool.query('UPDATE admin_users SET password_hash = NULL WHERE id = $1', [admin.id]);

    await expect(getAdminSession(pool, session.token, at(60 * 1000))).resolves.toBeNull();
    await expect(
      createAdminSession(
        pool,
        admin.id,
        { ip: '203.0.113.77', userAgent: 'UA/8' },
        T0,
      ),
    ).rejects.toBeInstanceOf(AdminStateError);
  });

  it('requires the admin to be active and not locked', async () => {
    const admin = await createActiveAdmin(pool);
    const session = await createAdminSession(
      pool,
      admin.id,
      { ip: '203.0.113.74', userAgent: 'UA/5' },
      T0,
    );

    await pool.query(
      `UPDATE admin_users SET locked_until = $2 WHERE id = $1`,
      [admin.id, at(10 * 60 * 1000)],
    );
    await expect(getAdminSession(pool, session.token, at(60 * 1000))).resolves.toBeNull();

    await pool.query('UPDATE admin_users SET locked_until = NULL WHERE id = $1', [admin.id]);
    await expect(getAdminSession(pool, session.token, at(61 * 1000))).resolves.not.toBeNull();

    await pool.query(`UPDATE admin_users SET status = 'disabled' WHERE id = $1`, [admin.id]);
    await expect(getAdminSession(pool, session.token, at(62 * 1000))).resolves.toBeNull();
  });

  it('revokes a single session immediately and audits admin.session.revoked', async () => {
    const admin = await createActiveAdmin(pool);
    const session = await createAdminSession(
      pool,
      admin.id,
      { ip: '203.0.113.75', userAgent: 'UA/6' },
      T0,
    );
    const actor = adminActor(admin.id);
    const revokedAt = at(5 * 1000);

    await revokeAdminSession(pool, session.token, actor, revokedAt);

    await expect(getAdminSession(pool, session.token, at(10 * 1000))).resolves.toBeNull();
    const stored = await pool.query<{ revoked_at: Date | null }>(
      'SELECT revoked_at FROM admin_sessions WHERE id = $1',
      [session.sessionId],
    );
    expect(stored.rows[0]?.revoked_at?.toISOString()).toBe(revokedAt.toISOString());

    const audit = await listAudit(pool, { eventType: 'admin.session.revoked' });
    expect(audit.items).toHaveLength(1);
    const event = audit.items[0]!;
    expect(event.result).toBe('success');
    expect(event.actorType).toBe('admin');
    expect(event.actorId).toBe(admin.id);
    expect(event.targetType).toBe('admin_session');
    expect(event.targetId).toBe(session.sessionId);
    expect(event.metadata).toMatchObject({
      adminId: admin.id,
      sessionId: session.sessionId,
    });
    expect(JSON.stringify(audit.items)).not.toContain(session.token);

    // Revoking again or an unknown token is a silent no-op.
    await revokeAdminSession(pool, session.token, actor, at(11 * 1000));
    await revokeAdminSession(pool, 'unknown-token', actor, at(11 * 1000));
    expect((await listAudit(pool, { eventType: 'admin.session.revoked' })).items).toHaveLength(1);
  });

  it('revokes all sessions except the current one and audits each revocation', async () => {
    const admin = await createActiveAdmin(pool);
    const meta = { ip: '203.0.113.76', userAgent: 'UA/7' };
    const kept = await createAdminSession(pool, admin.id, meta, T0);
    const second = await createAdminSession(pool, admin.id, meta, T0);
    const third = await createAdminSession(pool, admin.id, meta, T0);
    const actor = adminActor(admin.id);

    const revokedCount = await revokeAllAdminSessions(
      pool,
      admin.id,
      actor,
      kept.sessionId,
      at(1000),
    );
    expect(revokedCount).toBe(2);
    await expect(getAdminSession(pool, kept.token, at(2000))).resolves.not.toBeNull();
    await expect(getAdminSession(pool, second.token, at(2000))).resolves.toBeNull();
    await expect(getAdminSession(pool, third.token, at(2000))).resolves.toBeNull();

    const audit = await listAudit(pool, { eventType: 'admin.session.revoked' });
    expect(audit.items).toHaveLength(2);
    expect(audit.items.map((item) => item.targetId).sort()).toEqual(
      [second.sessionId, third.sessionId].sort(),
    );
    for (const item of audit.items) {
      expect(item.metadata).toMatchObject({ adminId: admin.id });
      expect(item.actorId).toBe(admin.id);
    }
    const serialized = JSON.stringify(audit.items);
    expect(serialized).not.toContain(kept.token);
    expect(serialized).not.toContain(second.token);
    expect(serialized).not.toContain(third.token);

    const remaining = await revokeAllAdminSessions(pool, admin.id, actor, undefined, at(3000));
    expect(remaining).toBe(1);
    await expect(getAdminSession(pool, kept.token, at(4000))).resolves.toBeNull();
    expect((await listAudit(pool, { eventType: 'admin.session.revoked' })).items).toHaveLength(3);

    const unknown = await revokeAllAdminSessions(
      pool,
      '00000000-0000-0000-0000-000000000000',
      actor,
    );
    expect(unknown).toBe(0);
  });
});
