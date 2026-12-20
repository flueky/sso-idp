import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { withTransaction, type Db } from '../../db/pool.js';
import { isUuid } from '../accounts/users.js';
import { writeAudit, type AuditActor } from '../audit/service.js';
import { getSettings } from '../settings/service.js';
import {
  AdminNotFoundError,
  AdminStateError,
  getAdminById,
  type AdminUser,
} from './service.js';

export interface AdminSessionMeta {
  ip: string | null;
  userAgent: string | null;
  requestId?: string | null;
}

export interface CreatedAdminSession {
  token: string;
  sessionId: string;
  expiresAt: Date;
}

export interface ResolvedAdminSession {
  admin: AdminUser;
  sessionId: string;
}

function hashSessionToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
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
 * Creates an admin session. Only the SHA-256 digest of the 32-byte base64url token is stored.
 */
export async function createAdminSession(
  pool: Db,
  adminId: string,
  meta: AdminSessionMeta,
  now: Date = new Date(),
): Promise<CreatedAdminSession> {
  if (!isUuid(adminId)) {
    throw new AdminNotFoundError();
  }
  const admin = await getAdminById(pool, adminId);
  if (!admin) {
    throw new AdminNotFoundError();
  }
  if (admin.status !== 'active' || admin.passwordHash === null) {
    throw new AdminStateError('管理员账户未激活、未设置密码或已禁用');
  }
  if (admin.lockedUntil !== null && admin.lockedUntil.getTime() > now.getTime()) {
    throw new AdminStateError('管理员账户已锁定');
  }

  const settings = await getSettings(pool);
  const token = randomBytes(32).toString('base64url');
  const tokenHash = hashSessionToken(token);
  const sessionId = randomUUID();
  const expiresAt = new Date(now.getTime() + settings.adminSessionAbsoluteSeconds * 1000);

  await pool.query(
    `INSERT INTO admin_sessions
       (id, admin_id, token_hash, created_at, last_seen_at, expires_at, ip, user_agent)
     VALUES ($1, $2, $3, $4, $4, $5, $6, $7)`,
    [sessionId, adminId, tokenHash, now, expiresAt, meta.ip, meta.userAgent],
  );

  return { token, sessionId, expiresAt };
}

/**
 * Resolves an admin session token. Returns null when the token is unknown, revoked, idle-expired,
 * absolutely expired, or when the admin is no longer active or is locked. Advances last_seen_at.
 */
export async function getAdminSession(
  pool: Db,
  rawToken: string,
  now: Date = new Date(),
): Promise<ResolvedAdminSession | null> {
  if (typeof rawToken !== 'string' || rawToken.length === 0) {
    return null;
  }
  const tokenHash = hashSessionToken(rawToken);
  const result = await pool.query<{
    id: string;
    admin_id: string;
    last_seen_at: Date | string;
    expires_at: Date | string;
    revoked_at: Date | string | null;
  }>(
    `SELECT id, admin_id, last_seen_at, expires_at, revoked_at
       FROM admin_sessions
      WHERE token_hash = $1`,
    [tokenHash],
  );
  const row = result.rows[0];
  if (!row || row.revoked_at !== null) {
    return null;
  }

  const nowMs = now.getTime();
  const expiresAtMs = toDate(row.expires_at).getTime();
  if (nowMs >= expiresAtMs) {
    return null;
  }
  const settings = await getSettings(pool);
  const lastSeenMs = toDate(row.last_seen_at).getTime();
  if (nowMs - lastSeenMs >= settings.adminSessionIdleSeconds * 1000) {
    return null;
  }

  const admin = await getAdminById(pool, row.admin_id);
  if (!admin || admin.status !== 'active' || admin.passwordHash === null) {
    return null;
  }
  if (admin.lockedUntil !== null && admin.lockedUntil.getTime() > nowMs) {
    return null;
  }

  const touched = await pool.query(
    `UPDATE admin_sessions
        SET last_seen_at = $2
      WHERE id = $1 AND revoked_at IS NULL`,
    [row.id, now],
  );
  if ((touched.rowCount ?? 0) === 0) {
    return null;
  }

  return { admin, sessionId: row.id };
}

/**
 * Revokes the session identified by a raw token and writes an admin.session.revoked audit event.
 * Unknown or already-revoked tokens are a silent no-op (idempotent logout).
 */
export async function revokeAdminSession(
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
    const revoked = await client.query<{ id: string; admin_id: string }>(
      `UPDATE admin_sessions
          SET revoked_at = $2
        WHERE token_hash = $1 AND revoked_at IS NULL
        RETURNING id, admin_id`,
      [tokenHash, now],
    );
    const row = revoked.rows[0];
    if (!row) {
      return;
    }
    await writeAudit(client, {
      eventType: 'admin.session.revoked',
      result: 'success',
      actor,
      targetType: 'admin_session',
      targetId: row.id,
      metadata: { adminId: row.admin_id, sessionId: row.id },
    });
  });
}

/**
 * Revokes all unrevoked sessions for an admin, optionally keeping one session (e.g. the current
 * console session). Writes one admin.session.revoked audit event per revoked session.
 */
export async function revokeAllAdminSessions(
  pool: Db,
  adminId: string,
  actor: AuditActor,
  exceptSessionId?: string,
  now: Date = new Date(),
): Promise<number> {
  if (!isUuid(adminId)) {
    return 0;
  }
  return runInTransaction(pool, async (client) => {
    const params: unknown[] = [adminId, now];
    let sql = `UPDATE admin_sessions
                  SET revoked_at = $2
                WHERE admin_id = $1 AND revoked_at IS NULL`;
    if (typeof exceptSessionId === 'string' && exceptSessionId.length > 0) {
      params.push(exceptSessionId);
      sql += ' AND id::text <> $3';
    }
    sql += ' RETURNING id';
    const revoked = await client.query<{ id: string }>(sql, params);
    for (const row of revoked.rows) {
      await writeAudit(client, {
        eventType: 'admin.session.revoked',
        result: 'success',
        actor,
        targetType: 'admin_session',
        targetId: row.id,
        metadata: { adminId, sessionId: row.id },
      });
    }
    return revoked.rows.length;
  });
}
