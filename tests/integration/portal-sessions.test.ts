import { createHash } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  activateUser,
  createUser,
  issueUserActivationToken,
  setUserStatus,
  softDeleteUser,
  type User,
} from '../../src/modules/accounts/users.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import {
  createPortalSession,
  getPortalSession,
  revokeAllPortalSessions,
  revokePortalSession,
} from '../../src/modules/sessions/portal-sessions.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const systemActor: AuditActor = { type: 'system', id: null };
const PASSWORD = 'Portal-Password-123';
const IDLE_MS = 1800 * 1000;
const ABSOLUTE_MS = 28800 * 1000;
const T0 = new Date('2026-12-21T00:00:00.000Z');

function at(offsetMs: number): Date {
  return new Date(T0.getTime() + offsetMs);
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function userActor(user: User): AuditActor {
  return {
    type: 'user',
    id: user.id,
    ip: '203.0.113.90',
    userAgent: 'vitest-portal',
    requestId: 'req-portal',
  };
}

async function createActiveUser(pool: Pool, email = 'portal@example.com'): Promise<User> {
  const created = await createUser(
    pool,
    { email, displayName: 'Portal User' },
    systemActor,
  );
  const { token } = await issueUserActivationToken(pool, created.id, systemActor);
  return activateUser(pool, token, PASSWORD, systemActor);
}

describe('portal sessions', () => {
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

  it('creates a 32-byte base64url token, stores only its SHA-256 hash, and audits creation', async () => {
    const user = await createActiveUser(pool);
    const meta = { ip: '203.0.113.91', userAgent: 'UA/1', requestId: 'req-1' };
    const session = await createPortalSession(pool, user.id, meta, T0);

    expect(session.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(session.token, 'base64url')).toHaveLength(32);
    expect(session.sessionId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    expect(session.expiresAt.toISOString()).toBe(at(ABSOLUTE_MS).toISOString());

    const rows = await pool.query<{
      id: string;
      organization_id: string;
      user_id: string;
      token_hash: string;
      created_at: Date;
      last_seen_at: Date;
      expires_at: Date;
      revoked_at: Date | null;
      ip: string | null;
      user_agent: string | null;
    }>(
      `SELECT id, organization_id, user_id, token_hash, created_at, last_seen_at,
              expires_at, revoked_at, ip, user_agent
         FROM portal_sessions`,
    );
    expect(rows.rows).toHaveLength(1);
    const row = rows.rows[0]!;
    expect(row.id).toBe(session.sessionId);
    expect(row.organization_id).toBe('default');
    expect(row.user_id).toBe(user.id);
    expect(row.token_hash).toBe(sha256Hex(session.token));
    expect(row.token_hash).not.toBe(session.token);
    expect(row.created_at.toISOString()).toBe(T0.toISOString());
    expect(row.last_seen_at.toISOString()).toBe(T0.toISOString());
    expect(row.expires_at.toISOString()).toBe(at(ABSOLUTE_MS).toISOString());
    expect(row.revoked_at).toBeNull();
    expect(row.ip).toBe(meta.ip);
    expect(row.user_agent).toBe(meta.userAgent);

    const rawRows = await pool.query<{ row: string }>(
      'SELECT row_to_json(portal_sessions)::text AS row FROM portal_sessions',
    );
    expect(rawRows.rows[0]?.row).not.toContain(session.token);

    const audit = await listAudit(pool, { eventType: 'portal.session.created' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]).toMatchObject({
      result: 'success',
      actorType: 'user',
      actorId: user.id,
      targetType: 'portal_session',
      targetId: session.sessionId,
      metadata: { userId: user.id, sessionId: session.sessionId },
    });
    expect(JSON.stringify(audit.items)).not.toContain(session.token);
  });

  it('resolves a valid session to its active user and advances last_seen_at', async () => {
    const user = await createActiveUser(pool);
    const session = await createPortalSession(pool, user.id, { ip: null, userAgent: null }, T0);
    const later = at(10 * 60 * 1000);

    const resolved = await getPortalSession(pool, session.token, later);
    expect(resolved).not.toBeNull();
    expect(resolved?.user.id).toBe(user.id);
    expect(resolved?.user.status).toBe('active');
    expect(resolved?.session.id).toBe(session.sessionId);
    expect(resolved?.session.userId).toBe(user.id);

    const stored = await pool.query<{ last_seen_at: Date }>(
      'SELECT last_seen_at FROM portal_sessions WHERE id = $1',
      [session.sessionId],
    );
    expect(stored.rows[0]?.last_seen_at.toISOString()).toBe(later.toISOString());

    await expect(getPortalSession(pool, 'unknown-token', later)).resolves.toBeNull();
  });

  it('expires after the 30-minute idle timeout and at the 8-hour absolute cap', async () => {
    const user = await createActiveUser(pool);
    const active = await createPortalSession(pool, user.id, { ip: null, userAgent: null }, T0);
    const idle = await createPortalSession(pool, user.id, { ip: null, userAgent: null }, T0);

    expect(await getPortalSession(pool, active.token, at(IDLE_MS - 1000))).not.toBeNull();
    expect(await getPortalSession(pool, idle.token, at(IDLE_MS + 1000))).toBeNull();

    const idleStored = await pool.query<{ last_seen_at: Date }>(
      'SELECT last_seen_at FROM portal_sessions WHERE id = $1',
      [idle.sessionId],
    );
    expect(idleStored.rows[0]?.last_seen_at.toISOString()).toBe(T0.toISOString());

    const refreshedAt = at(IDLE_MS + 2000);
    expect(await getPortalSession(pool, active.token, refreshedAt)).not.toBeNull();
    expect(
      await getPortalSession(pool, active.token, at(ABSOLUTE_MS + 1000)),
    ).toBeNull();
  });

  it('returns null when the user is disabled or deleted', async () => {
    const user = await createActiveUser(pool);
    const session = await createPortalSession(pool, user.id, { ip: null, userAgent: null }, T0);

    await setUserStatus(pool, user.id, 'disabled', systemActor);
    expect(await getPortalSession(pool, session.token, at(62 * 1000))).toBeNull();

    await setUserStatus(pool, user.id, 'active', systemActor);
    await softDeleteUser(pool, user.id, systemActor);
    expect(await getPortalSession(pool, session.token, at(63 * 1000))).toBeNull();
  });

  it('revokes one session immediately and audits portal.session.revoked once', async () => {
    const user = await createActiveUser(pool);
    const session = await createPortalSession(pool, user.id, { ip: null, userAgent: null }, T0);
    const actor = userActor(user);
    const revokedAt = at(5 * 1000);

    await revokePortalSession(pool, session.token, actor, revokedAt);

    expect(await getPortalSession(pool, session.token, at(10 * 1000))).toBeNull();
    const stored = await pool.query<{ revoked_at: Date | null }>(
      'SELECT revoked_at FROM portal_sessions WHERE id = $1',
      [session.sessionId],
    );
    expect(stored.rows[0]?.revoked_at?.toISOString()).toBe(revokedAt.toISOString());

    const audit = await listAudit(pool, { eventType: 'portal.session.revoked' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]).toMatchObject({
      result: 'success',
      actorType: 'user',
      actorId: user.id,
      targetType: 'portal_session',
      targetId: session.sessionId,
      metadata: { userId: user.id, sessionId: session.sessionId },
    });
    expect(JSON.stringify(audit.items)).not.toContain(session.token);

    await revokePortalSession(pool, session.token, actor, at(11 * 1000));
    await revokePortalSession(pool, 'unknown-token', actor, at(11 * 1000));
    expect((await listAudit(pool, { eventType: 'portal.session.revoked' })).items).toHaveLength(1);
  });

  it('revokes all sessions except the current one and audits each revocation', async () => {
    const user = await createActiveUser(pool);
    const meta = { ip: '203.0.113.92', userAgent: 'UA/2' };
    const kept = await createPortalSession(pool, user.id, meta, T0);
    const second = await createPortalSession(pool, user.id, meta, T0);
    const third = await createPortalSession(pool, user.id, meta, T0);
    const actor = userActor(user);

    const revokedCount = await revokeAllPortalSessions(
      pool,
      user.id,
      actor,
      kept.sessionId,
      at(1000),
    );
    expect(revokedCount).toBe(2);
    expect(await getPortalSession(pool, kept.token, at(2000))).not.toBeNull();
    expect(await getPortalSession(pool, second.token, at(2000))).toBeNull();
    expect(await getPortalSession(pool, third.token, at(2000))).toBeNull();

    const audit = await listAudit(pool, { eventType: 'portal.session.revoked' });
    expect(audit.items).toHaveLength(2);
    expect(audit.items.map((item) => item.targetId).sort()).toEqual(
      [second.sessionId, third.sessionId].sort(),
    );
    for (const item of audit.items) {
      expect(item.metadata).toMatchObject({ userId: user.id });
      expect(item.actorId).toBe(user.id);
    }
    const serialized = JSON.stringify(audit.items);
    expect(serialized).not.toContain(kept.token);
    expect(serialized).not.toContain(second.token);
    expect(serialized).not.toContain(third.token);

    const remaining = await revokeAllPortalSessions(pool, user.id, actor, undefined, at(3000));
    expect(remaining).toBe(1);
    expect(await getPortalSession(pool, kept.token, at(4000))).toBeNull();

    const unknown = await revokeAllPortalSessions(
      pool,
      '00000000-0000-0000-0000-000000000000',
      actor,
    );
    expect(unknown).toBe(0);
  });
});
