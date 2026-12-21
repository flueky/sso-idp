import { randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { withTransaction, type Db } from '../../db/pool.js';
import { isUuid } from '../accounts/users.js';
import { writeAudit, type AuditActor } from '../audit/service.js';
import { getSettings, type SecuritySettings } from '../settings/service.js';

export interface UserSession {
  id: string;
  userId: string;
  providerUid: string;
  createdAt: Date;
  lastSeenAt: Date;
  absoluteExpiresAt: Date;
  revokedAt: Date | null;
  revokeReason: string | null;
  ip: string | null;
  userAgent: string | null;
}

export interface ProviderSessionSavedInput {
  providerUid: string;
  userId: string;
  ip?: string | null;
  userAgent?: string | null;
}

export interface ListUserSessionsFilter {
  userId?: string;
  activeOnly?: boolean;
  now?: Date;
}

const USER_SESSION_COLUMNS = `id, user_id, provider_uid, created_at, last_seen_at,
  absolute_expires_at, revoked_at, revoke_reason, ip, user_agent`;

const OIDC_SESSION_MODELS = ['Session', 'AuthorizationCode', 'Interaction'];
const EXPIRED_REVOKE_REASON = 'expired';
const systemActor: AuditActor = { type: 'system', id: null };

interface UserSessionRow {
  id: string;
  user_id: string;
  provider_uid: string;
  created_at: Date | string;
  last_seen_at: Date | string;
  absolute_expires_at: Date | string;
  revoked_at: Date | string | null;
  revoke_reason: string | null;
  ip: string | null;
  user_agent: string | null;
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
}

function toNullableDate(value: Date | string | null): Date | null {
  return value === null ? null : toDate(value);
}

function mapUserSessionRow(row: UserSessionRow): UserSession {
  return {
    id: row.id,
    userId: row.user_id,
    providerUid: row.provider_uid,
    createdAt: toDate(row.created_at),
    lastSeenAt: toDate(row.last_seen_at),
    absoluteExpiresAt: toDate(row.absolute_expires_at),
    revokedAt: toNullableDate(row.revoked_at),
    revokeReason: row.revoke_reason,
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

/**
 * A session is active only when it has not been revoked, the current time is strictly before
 * the absolute expiry, and the idle elapsed time is strictly less than the idle timeout.
 * Reaching either timeout boundary exactly counts as expired.
 */
export function isUserSessionActive(
  session: UserSession,
  settings: SecuritySettings,
  now: Date = new Date(),
): boolean {
  if (session.revokedAt !== null) {
    return false;
  }
  const nowMs = now.getTime();
  if (nowMs >= session.absoluteExpiresAt.getTime()) {
    return false;
  }
  return nowMs - session.lastSeenAt.getTime() < settings.sessionIdleSeconds * 1000;
}

/**
 * Records a provider session in the ledger on its first save. Later saves for the same provider
 * uid only refresh last_seen_at; created_at, absolute_expires_at, and client metadata stay fixed.
 */
export async function recordProviderSessionSaved(
  pool: Db,
  input: ProviderSessionSavedInput,
  now: Date = new Date(),
): Promise<void> {
  const settings = await getSettings(pool);
  const absoluteExpiresAt = new Date(now.getTime() + settings.sessionAbsoluteSeconds * 1000);
  const id = randomUUID();

  await pool.query(
    `INSERT INTO user_sessions
       (id, user_id, provider_uid, created_at, last_seen_at, absolute_expires_at, ip, user_agent)
     VALUES ($1, $2, $3, $4, $4, $5, $6, $7)
     ON CONFLICT (provider_uid) DO UPDATE
       SET last_seen_at = EXCLUDED.last_seen_at`,
    [id, input.userId, input.providerUid, now, absoluteExpiresAt, input.ip ?? null, input.userAgent ?? null],
  );
}

/**
 * Refreshes last_seen_at for an existing active ledger session. Returns null without modifying
 * the row when the session is missing, revoked, absolutely expired, or idle-expired.
 */
export async function touchUserSession(
  pool: Db,
  providerUid: string,
  now: Date = new Date(),
): Promise<UserSession | null> {
  const session = await getUserSessionByProviderUid(pool, providerUid);
  if (!session) {
    return null;
  }
  const settings = await getSettings(pool);
  if (!isUserSessionActive(session, settings, now)) {
    return null;
  }

  const updated = await pool.query<UserSessionRow>(
    `UPDATE user_sessions
        SET last_seen_at = $2
      WHERE id = $1 AND revoked_at IS NULL
      RETURNING ${USER_SESSION_COLUMNS}`,
    [session.id, now],
  );
  const row = updated.rows[0];
  return row ? mapUserSessionRow(row) : null;
}

export async function getUserSessionByProviderUid(
  pool: Db,
  providerUid: string,
): Promise<UserSession | null> {
  if (typeof providerUid !== 'string' || providerUid.length === 0) {
    return null;
  }
  const result = await pool.query<UserSessionRow>(
    `SELECT ${USER_SESSION_COLUMNS}
       FROM user_sessions
      WHERE provider_uid = $1`,
    [providerUid],
  );
  const row = result.rows[0];
  return row ? mapUserSessionRow(row) : null;
}

/**
 * Lists ledger sessions ordered by newest creation first. When activeOnly is set, sessions are
 * filtered using isUserSessionActive at filter.now (defaults to the current time).
 */
export async function listUserSessions(
  pool: Db,
  filter: ListUserSessionsFilter = {},
): Promise<UserSession[]> {
  let result;
  if (filter.userId !== undefined) {
    if (!isUuid(filter.userId)) {
      return [];
    }
    result = await pool.query<UserSessionRow>(
      `SELECT ${USER_SESSION_COLUMNS}
         FROM user_sessions
        WHERE user_id = $1
        ORDER BY created_at DESC, id DESC`,
      [filter.userId],
    );
  } else {
    result = await pool.query<UserSessionRow>(
      `SELECT ${USER_SESSION_COLUMNS}
         FROM user_sessions
        ORDER BY created_at DESC, id DESC`,
    );
  }

  const sessions = result.rows.map(mapUserSessionRow);
  if (filter.activeOnly !== true) {
    return sessions;
  }
  const settings = await getSettings(pool);
  const now = filter.now ?? new Date();
  return sessions.filter((session) => isUserSessionActive(session, settings, now));
}

/**
 * Marks one ledger session revoked and deletes oidc_models Session/AuthorizationCode/Interaction
 * rows for that provider uid. Missing or already-revoked sessions are an idempotent no-op that
 * writes no duplicate audit event.
 */
export async function revokeSessionByUid(
  pool: Db,
  providerUid: string,
  reason: string,
  actor: AuditActor,
  now: Date = new Date(),
): Promise<void> {
  if (typeof providerUid !== 'string' || providerUid.length === 0) {
    return;
  }
  await runInTransaction(pool, async (client) => {
    const updated = await client.query<UserSessionRow>(
      `UPDATE user_sessions
          SET revoked_at = $2, revoke_reason = $3
        WHERE provider_uid = $1 AND revoked_at IS NULL
        RETURNING ${USER_SESSION_COLUMNS}`,
      [providerUid, now, reason],
    );
    await client.query(
      `DELETE FROM oidc_models
        WHERE uid = $1 AND model = ANY($2::text[])`,
      [providerUid, OIDC_SESSION_MODELS],
    );

    const row = updated.rows[0];
    if (!row) {
      return;
    }
    const session = mapUserSessionRow(row);
    await writeAudit(client, {
      eventType: 'session.revoked',
      result: 'success',
      actor,
      targetType: 'user_session',
      targetId: session.id,
      metadata: { userId: session.userId, sessionId: session.id, reason },
    });
  });
}

/**
 * Revokes all unrevoked ledger sessions for a user, deletes every oidc_models row whose
 * account_id is that user, and records one session.revoked audit event with the count and reason.
 */
export async function revokeUserSessions(
  pool: Db,
  userId: string,
  reason: string,
  actor: AuditActor,
  now: Date = new Date(),
): Promise<number> {
  if (!isUuid(userId)) {
    return 0;
  }
  return runInTransaction(pool, async (client) => {
    const revoked = await client.query<{ id: string }>(
      `UPDATE user_sessions
          SET revoked_at = $2, revoke_reason = $3
        WHERE user_id = $1 AND revoked_at IS NULL
        RETURNING id`,
      [userId, now, reason],
    );
    await client.query('DELETE FROM oidc_models WHERE account_id = $1', [userId]);

    const count = revoked.rows.length;
    if (count > 0) {
      await writeAudit(client, {
        eventType: 'session.revoked',
        result: 'success',
        actor,
        targetType: 'user',
        targetId: userId,
        metadata: { count, reason },
      });
    }
    return count;
  });
}

/**
 * Expires all unrevoked ledger sessions that are idle-expired or absolutely expired at now,
 * deletes oidc_models rows matching those sessions' provider uids, and writes one session.expired
 * audit event per expired session. Reaching a timeout boundary exactly counts as expired.
 */
export async function expireInactiveUserSessions(
  pool: Db,
  now: Date = new Date(),
): Promise<number> {
  return runInTransaction(pool, async (client) => {
    const settings = await getSettings(client);
    const idleCutoff = new Date(now.getTime() - settings.sessionIdleSeconds * 1000);
    const expired = await client.query<UserSessionRow>(
      `UPDATE user_sessions
          SET revoked_at = $1, revoke_reason = $3
        WHERE revoked_at IS NULL
          AND (absolute_expires_at <= $1 OR last_seen_at <= $2)
        RETURNING ${USER_SESSION_COLUMNS}`,
      [now, idleCutoff, EXPIRED_REVOKE_REASON],
    );
    const sessions = expired.rows.map(mapUserSessionRow);
    if (sessions.length === 0) {
      return 0;
    }

    const providerUids = sessions.map((session) => session.providerUid);
    await client.query('DELETE FROM oidc_models WHERE uid = ANY($1::text[])', [providerUids]);

    for (const session of sessions) {
      await writeAudit(client, {
        eventType: 'session.expired',
        result: 'success',
        actor: systemActor,
        targetType: 'user_session',
        targetId: session.id,
        metadata: {
          userId: session.userId,
          sessionId: session.id,
          reason: EXPIRED_REVOKE_REASON,
        },
      });
    }
    return sessions.length;
  });
}
