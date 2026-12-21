import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { withTransaction, type Db } from '../../db/pool.js';
import { getUserById, isUuid, type User } from '../accounts/users.js';
import { writeAudit, type AuditActor } from '../audit/service.js';
import { getSettings } from '../settings/service.js';

export const PORTAL_SESSION_COOKIE_NAME = 'sso_portal_session';
export const PORTAL_SESSION_COOKIE_PATH = '/account';

export interface PortalSession {
  id: string;
  userId: string;
  createdAt: Date;
  lastSeenAt: Date;
  expiresAt: Date;
  revokedAt: Date | null;
  ip: string | null;
  userAgent: string | null;
}

export interface PortalSessionMeta {
  ip: string | null;
  userAgent: string | null;
  requestId?: string | null;
}

export interface CreatedPortalSession {
  token: string;
  sessionId: string;
  expiresAt: Date;
}

export interface ResolvedPortalSession {
  session: PortalSession;
  user: User;
}

interface PortalSessionRow {
  id: string;
  user_id: string;
  token_hash: string;
  created_at: Date | string;
  last_seen_at: Date | string;
  expires_at: Date | string;
  revoked_at: Date | string | null;
  ip: string | null;
  user_agent: string | null;
}

const PORTAL_SESSION_COLUMNS = `id, user_id, token_hash, created_at, last_seen_at,
  expires_at, revoked_at, ip, user_agent`;

function hashSessionToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
}

function toNullableDate(value: Date | string | null): Date | null {
  return value === null ? null : toDate(value);
}

function mapPortalSessionRow(row: PortalSessionRow): PortalSession {
  return {
    id: row.id,
    userId: row.user_id,
    createdAt: toDate(row.created_at),
    lastSeenAt: toDate(row.last_seen_at),
    expiresAt: toDate(row.expires_at),
    revokedAt: toNullableDate(row.revoked_at),
    ip: row.ip,
    userAgent: row.user_agent,
  };
}

function isPoolClient(db: Db): db is PoolClient {
  return typeof (db as Partial<PoolClient>).release === 'function';
}

async function runInTransaction<T>(db: Db, fn: (client: Db) => Promise<T>): Promise<T> {
  if (isPoolClient(db)) {
    return fn(db);
  }
  return withTransaction(db as Pool, fn);
}

function actorForUser(userId: string, meta: PortalSessionMeta): AuditActor {
  return {
    type: 'user',
    id: userId,
    ip: meta.ip,
    userAgent: meta.userAgent,
    requestId: meta.requestId ?? null,
  };
}

/**
 * Creates a self-service portal session. Only the SHA-256 digest of the 32-byte base64url token
 * is persisted; the raw token is returned once for the cookie.
 */
export async function createPortalSession(
  pool: Db,
  userId: string,
  meta: PortalSessionMeta,
  now: Date = new Date(),
): Promise<CreatedPortalSession> {
  if (!isUuid(userId)) {
    throw new Error('invalid user id');
  }
  const user = await getUserById(pool, userId);
  if (!user || user.status !== 'active' || user.deletedAt !== null) {
    throw new Error('user is not active');
  }

  const settings = await getSettings(pool);
  const token = randomBytes(32).toString('base64url');
  const tokenHash = hashSessionToken(token);
  const sessionId = randomUUID();
  const expiresAt = new Date(now.getTime() + settings.portalSessionAbsoluteSeconds * 1000);
  const actor = actorForUser(userId, meta);

  return runInTransaction(pool, async (client) => {
    await client.query(
      `INSERT INTO portal_sessions
         (id, user_id, token_hash, created_at, last_seen_at, expires_at, ip, user_agent)
       VALUES ($1, $2, $3, $4, $4, $5, $6, $7)`,
      [sessionId, userId, tokenHash, now, expiresAt, meta.ip, meta.userAgent],
    );
    await writeAudit(client, {
      eventType: 'portal.session.created',
      result: 'success',
      actor,
      targetType: 'portal_session',
      targetId: sessionId,
      metadata: { userId, sessionId },
    });
    return { token, sessionId, expiresAt };
  });
}

/**
 * Resolves a portal session token to its active user. Returns null when the token is unknown,
 * revoked, idle-expired, absolutely expired, or when the user is no longer active. Advances
 * last_seen_at for a valid session.
 */
export async function getPortalSession(
  pool: Db,
  rawToken: string,
  now: Date = new Date(),
): Promise<ResolvedPortalSession | null> {
  if (typeof rawToken !== 'string' || rawToken.length === 0) {
    return null;
  }
  const tokenHash = hashSessionToken(rawToken);
  const result = await pool.query<PortalSessionRow>(
    `SELECT ${PORTAL_SESSION_COLUMNS} FROM portal_sessions WHERE token_hash = $1`,
    [tokenHash],
  );
  const row = result.rows[0];
  if (!row || row.revoked_at !== null) {
    return null;
  }

  const nowMs = now.getTime();
  if (nowMs >= toDate(row.expires_at).getTime()) {
    return null;
  }
  const settings = await getSettings(pool);
  if (nowMs - toDate(row.last_seen_at).getTime() >= settings.portalSessionIdleSeconds * 1000) {
    return null;
  }

  const user = await getUserById(pool, row.user_id);
  if (!user || user.status !== 'active' || user.deletedAt !== null) {
    return null;
  }

  const touched = await pool.query(
    `UPDATE portal_sessions
        SET last_seen_at = $2
      WHERE id = $1 AND revoked_at IS NULL`,
    [row.id, now],
  );
  if ((touched.rowCount ?? 0) === 0) {
    return null;
  }

  return { session: mapPortalSessionRow(row), user };
}

/**
 * Revokes the session identified by a raw token and writes a portal.session.revoked audit event.
 * Unknown or already-revoked tokens are a silent no-op (idempotent logout).
 */
export async function revokePortalSession(
  pool: Db,
  rawToken: string,
  actor: AuditActor,
  now: Date = new Date(),
): Promise<void> {
  if (typeof rawToken !== 'string' || rawToken.length === 0) {
    return;
  }
  const tokenHash = hashSessionToken(rawToken);
  await runInTransaction(pool, async (client) => {
    const revoked = await client.query<{ id: string; user_id: string }>(
      `UPDATE portal_sessions
          SET revoked_at = $2
        WHERE token_hash = $1 AND revoked_at IS NULL
        RETURNING id, user_id`,
      [tokenHash, now],
    );
    const row = revoked.rows[0];
    if (!row) {
      return;
    }
    await writeAudit(client, {
      eventType: 'portal.session.revoked',
      result: 'success',
      actor,
      targetType: 'portal_session',
      targetId: row.id,
      metadata: { userId: row.user_id, sessionId: row.id },
    });
  });
}

/**
 * Revokes all unrevoked portal sessions for a user, optionally keeping one session (e.g. the
 * current browser session after a password change). Writes one audit event per revoked session.
 */
export async function revokeAllPortalSessions(
  pool: Db,
  userId: string,
  actor: AuditActor,
  exceptSessionId?: string,
  now: Date = new Date(),
): Promise<number> {
  if (!isUuid(userId)) {
    return 0;
  }
  return runInTransaction(pool, async (client) => {
    const params: unknown[] = [userId, now];
    let sql = `UPDATE portal_sessions
                  SET revoked_at = $2
                WHERE user_id = $1 AND revoked_at IS NULL`;
    if (typeof exceptSessionId === 'string' && exceptSessionId.length > 0) {
      params.push(exceptSessionId);
      sql += ' AND id::text <> $3';
    }
    sql += ' RETURNING id';
    const revoked = await client.query<{ id: string }>(sql, params);
    for (const row of revoked.rows) {
      await writeAudit(client, {
        eventType: 'portal.session.revoked',
        result: 'success',
        actor,
        targetType: 'portal_session',
        targetId: row.id,
        metadata: { userId, sessionId: row.id },
      });
    }
    return revoked.rows.length;
  });
}
