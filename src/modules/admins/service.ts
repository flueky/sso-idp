import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { withTransaction, type Db } from '../../db/pool.js';
import {
  dummyVerifyPassword,
  hashPassword,
  validatePassword,
  verifyPassword,
} from '../accounts/password.js';
import {
  InvalidOneTimeTokenError,
  consumeOneTimeToken,
  issueOneTimeToken,
  type IssuedOneTimeToken,
} from '../accounts/one-time-tokens.js';
import { countRecentFailures, identifierHash, recordLoginFailure } from '../accounts/throttle.js';
import {
  EmailConflictError,
  InvalidCurrentPasswordError,
  InvalidEmailError,
  PasswordPolicyError,
  isUuid,
  normalizeEmail,
} from '../accounts/users.js';
import { writeAudit, type AuditActor, type AuditResult } from '../audit/service.js';
import { getSettings } from '../settings/service.js';

export { EmailConflictError, InvalidCurrentPasswordError, InvalidEmailError, PasswordPolicyError };
export { InvalidOneTimeTokenError };

export type AdminRole = 'super_admin';
export type AdminStatus = 'pending_activation' | 'active' | 'disabled';

export interface AdminUser {
  id: string;
  email: string;
  emailNormalized: string;
  displayName: string;
  role: AdminRole;
  status: AdminStatus;
  passwordHash: string | null;
  failedLoginCount: number;
  lockedUntil: Date | null;
  lastLoginAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export class AdminAlreadyInitializedError extends Error {
  constructor(message = '管理员已初始化，不能重复执行') {
    super(message);
    this.name = 'AdminAlreadyInitializedError';
  }
}

export class AdminNotFoundError extends Error {
  constructor(message = '管理员不存在') {
    super(message);
    this.name = 'AdminNotFoundError';
  }
}

export class AdminStateError extends Error {
  constructor(message = '管理员当前状态不允许该操作') {
    super(message);
    this.name = 'AdminStateError';
  }
}

export class LastAdminError extends Error {
  constructor(message = '不能禁用最后一个有效的超级管理员') {
    super(message);
    this.name = 'LastAdminError';
  }
}

const ADMIN_COLUMNS = `id, email, email_normalized, display_name, role, password_hash, status,
  failed_login_count, locked_until, last_login_at, created_at, updated_at`;

const ADMIN_CREATION_LOCK_ID = 724007;
const ADMIN_ACTIVATION_TTL_SECONDS = 24 * 60 * 60;
const ADMIN_PASSWORD_RESET_TTL_SECONDS = 60 * 60;

interface AdminRow {
  id: string;
  email: string;
  email_normalized: string;
  display_name: string;
  role: string;
  password_hash: string | null;
  status: AdminStatus;
  failed_login_count: number;
  locked_until: Date | string | null;
  last_login_at: Date | string | null;
  created_at: Date | string;
  updated_at: Date | string;
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
}

function toNullableDate(value: Date | string | null): Date | null {
  return value === null ? null : toDate(value);
}

function mapAdminRow(row: AdminRow): AdminUser {
  return {
    id: row.id,
    email: row.email,
    emailNormalized: row.email_normalized,
    displayName: row.display_name,
    role: 'super_admin',
    status: row.status,
    passwordHash: row.password_hash,
    failedLoginCount: row.failed_login_count,
    lockedUntil: toNullableDate(row.locked_until),
    lastLoginAt: toNullableDate(row.last_login_at),
    createdAt: toDate(row.created_at),
    updatedAt: toDate(row.updated_at),
  };
}

function isPoolClient(db: Db): db is PoolClient {
  return typeof (db as Partial<PoolClient>).release === 'function';
}

async function runInTransaction<T>(db: Db, fn: (client: Db) => Promise<T>): Promise<T> {
  if (isPoolClient(db)) {
    return fn(db);
  }
  return withTransaction(db, fn);
}

function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    (error as { code?: unknown }).code === '23505'
  );
}

function maskEmail(normalizedEmail: string): string {
  const at = normalizedEmail.indexOf('@');
  if (at <= 0) return '***';
  return `${normalizedEmail.slice(0, 1)}***@${normalizedEmail.slice(at + 1)}`;
}

async function acquireAdminLock(client: Db): Promise<void> {
  await client.query('SELECT pg_advisory_xact_lock($1)', [ADMIN_CREATION_LOCK_ID]);
}

async function resolveCreatedByAdminId(db: Db, actor: AuditActor): Promise<string | null> {
  if (actor.type !== 'admin' || !actor.id || !isUuid(actor.id)) {
    return null;
  }
  const result = await db.query('SELECT 1 FROM admin_users WHERE id = $1', [actor.id]);
  return (result.rowCount ?? 0) > 0 ? actor.id : null;
}

async function getAdminRowForUpdate(client: Db, id: string): Promise<AdminRow | null> {
  const result = await client.query<AdminRow>(
    `SELECT ${ADMIN_COLUMNS} FROM admin_users WHERE id = $1 FOR UPDATE`,
    [id],
  );
  return result.rows[0] ?? null;
}

async function findAdminByEmail(db: Db, emailNormalized: string): Promise<AdminUser | null> {
  const result = await db.query<AdminRow>(
    `SELECT ${ADMIN_COLUMNS} FROM admin_users WHERE email_normalized = $1 LIMIT 1`,
    [emailNormalized],
  );
  const row = result.rows[0];
  return row ? mapAdminRow(row) : null;
}

export async function getAdminById(db: Db, id: string): Promise<AdminUser | null> {
  if (!isUuid(id)) {
    return null;
  }
  const result = await db.query<AdminRow>(
    `SELECT ${ADMIN_COLUMNS} FROM admin_users WHERE id = $1`,
    [id],
  );
  const row = result.rows[0];
  return row ? mapAdminRow(row) : null;
}

async function revokeAllAdminSessionsInTx(
  client: Db,
  adminId: string,
  actor: AuditActor,
  reason: string,
  now: Date,
): Promise<number> {
  const result = await client.query<{ id: string }>(
    `UPDATE admin_sessions
        SET revoked_at = $2
      WHERE admin_id = $1 AND revoked_at IS NULL
      RETURNING id`,
    [adminId, now],
  );
  for (const row of result.rows) {
    await writeAudit(client, {
      eventType: 'admin.session.revoked',
      result: 'success',
      actor,
      targetType: 'admin_session',
      targetId: row.id,
      metadata: { adminId, sessionId: row.id, reason },
    });
  }
  return result.rows.length;
}

export interface IssuedAdminToken {
  admin: AdminUser;
  token: string;
  expiresAt: Date;
}

export interface CreateAdminInput {
  email: string;
  displayName?: string;
}

const DEFAULT_BOOTSTRAP_ACTOR: AuditActor = { type: 'system', id: null };

/**
 * Creates the very first pending super admin plus a 24h activation token. Rejects when any
 * admin_users record already exists, regardless of its status.
 */
export async function bootstrapFirstAdmin(
  pool: Db,
  email: string,
  actor: AuditActor = DEFAULT_BOOTSTRAP_ACTOR,
): Promise<IssuedAdminToken> {
  return runInTransaction(pool, async (client) => {
    await acquireAdminLock(client);
    const existing = await client.query('SELECT 1 FROM admin_users LIMIT 1');
    if ((existing.rowCount ?? 0) > 0) {
      throw new AdminAlreadyInitializedError();
    }

    const emailNormalized = normalizeEmail(email);
    const inserted = await client.query<AdminRow>(
      `INSERT INTO admin_users (id, email, email_normalized, display_name, role, status)
       VALUES ($1, $2, $3, '', 'super_admin', 'pending_activation')
       RETURNING ${ADMIN_COLUMNS}`,
      [randomUUID(), emailNormalized, emailNormalized],
    );
    const row = inserted.rows[0];
    if (!row) {
      throw new Error('failed to bootstrap first admin');
    }
    const admin = mapAdminRow(row);
    const createdByAdminId = await resolveCreatedByAdminId(client, actor);
    const issued = await issueOneTimeToken(client, {
      subjectType: 'admin',
      subjectId: admin.id,
      purpose: 'admin_activation',
      ttlSeconds: ADMIN_ACTIVATION_TTL_SECONDS,
      createdByAdminId,
    });
    await writeAudit(client, {
      eventType: 'admin.created',
      result: 'success',
      actor,
      targetType: 'admin',
      targetId: admin.id,
      metadata: {
        adminId: admin.id,
        status: admin.status,
        emailMasked: maskEmail(admin.emailNormalized),
        displayName: admin.displayName,
        role: admin.role,
        purpose: 'admin_activation',
        expiresAt: issued.expiresAt,
      },
    });
    return { admin, token: issued.token, expiresAt: issued.expiresAt };
  });
}

export async function createAdminUser(
  pool: Db,
  input: CreateAdminInput,
  actor: AuditActor,
): Promise<IssuedAdminToken> {
  const emailNormalized = normalizeEmail(input.email);
  const displayName = (input.displayName ?? '').trim();

  try {
    return await runInTransaction(pool, async (client) => {
      await acquireAdminLock(client);
      const inserted = await client.query<AdminRow>(
        `INSERT INTO admin_users
           (id, email, email_normalized, display_name, role, status)
         VALUES ($1, $2, $3, $4, 'super_admin', 'pending_activation')
         RETURNING ${ADMIN_COLUMNS}`,
        [randomUUID(), emailNormalized, emailNormalized, displayName],
      );
      const row = inserted.rows[0];
      if (!row) {
        throw new Error('failed to create admin');
      }
      const admin = mapAdminRow(row);
      const createdByAdminId = await resolveCreatedByAdminId(client, actor);
      const issued = await issueOneTimeToken(client, {
        subjectType: 'admin',
        subjectId: admin.id,
        purpose: 'admin_activation',
        ttlSeconds: ADMIN_ACTIVATION_TTL_SECONDS,
        createdByAdminId,
      });
      await writeAudit(client, {
        eventType: 'admin.created',
        result: 'success',
        actor,
        targetType: 'admin',
        targetId: admin.id,
        metadata: {
          adminId: admin.id,
          status: admin.status,
          emailMasked: maskEmail(admin.emailNormalized),
          displayName: admin.displayName,
          role: admin.role,
          purpose: 'admin_activation',
          expiresAt: issued.expiresAt,
        },
      });
      return { admin, token: issued.token, expiresAt: issued.expiresAt };
    });
  } catch (error) {
    if (isUniqueViolation(error)) {
      throw new EmailConflictError();
    }
    throw error;
  }
}

export async function listAdmins(pool: Db): Promise<AdminUser[]> {
  const result = await pool.query<AdminRow>(
    `SELECT ${ADMIN_COLUMNS} FROM admin_users ORDER BY created_at DESC, id DESC`,
  );
  return result.rows.map(mapAdminRow);
}

export async function activateAdminWithToken(
  pool: Db,
  rawToken: string,
  password: string,
  actor: AuditActor,
): Promise<AdminUser> {
  const settings = await getSettings(pool);
  const policyErrors = validatePassword(password, settings);
  if (policyErrors.length > 0) {
    throw new PasswordPolicyError(policyErrors);
  }
  const passwordHash = await hashPassword(password);

  return runInTransaction(pool, async (client) => {
    const consumed = await consumeOneTimeToken(client, rawToken, 'admin_activation');
    if (consumed.subjectType !== 'admin') {
      throw new InvalidOneTimeTokenError();
    }
    const existing = await getAdminRowForUpdate(client, consumed.subjectId);
    if (!existing) {
      throw new InvalidOneTimeTokenError();
    }
    if (existing.status !== 'pending_activation') {
      throw new AdminStateError('只有待激活管理员才能激活');
    }
    const updated = await client.query<AdminRow>(
      `UPDATE admin_users
          SET password_hash = $2,
              status = 'active',
              failed_login_count = 0,
              locked_until = NULL,
              updated_at = now()
        WHERE id = $1
        RETURNING ${ADMIN_COLUMNS}`,
      [existing.id, passwordHash],
    );
    const row = updated.rows[0];
    if (!row) {
      throw new InvalidOneTimeTokenError();
    }
    const admin = mapAdminRow(row);
    await writeAudit(client, {
      eventType: 'admin.activated',
      result: 'success',
      actor,
      targetType: 'admin',
      targetId: admin.id,
      metadata: { adminId: admin.id, status: admin.status, purpose: 'admin_activation' },
    });
    return admin;
  });
}

export async function issueAdminPasswordResetToken(
  pool: Db,
  adminId: string,
  actor: AuditActor,
): Promise<IssuedOneTimeToken> {
  if (!isUuid(adminId)) {
    throw new AdminNotFoundError();
  }
  return runInTransaction(pool, async (client) => {
    const existing = await client.query<{ status: AdminStatus }>(
      'SELECT status FROM admin_users WHERE id = $1 FOR UPDATE',
      [adminId],
    );
    const row = existing.rows[0];
    if (!row) {
      throw new AdminNotFoundError();
    }
    const createdByAdminId = await resolveCreatedByAdminId(client, actor);
    const issued = await issueOneTimeToken(client, {
      subjectType: 'admin',
      subjectId: adminId,
      purpose: 'admin_password_reset',
      ttlSeconds: ADMIN_PASSWORD_RESET_TTL_SECONDS,
      createdByAdminId,
    });
    await writeAudit(client, {
      eventType: 'admin.password_reset_issued',
      result: 'success',
      actor,
      targetType: 'admin',
      targetId: adminId,
      metadata: {
        adminId,
        purpose: 'admin_password_reset',
        expiresAt: issued.expiresAt,
        status: row.status,
      },
    });
    return issued;
  });
}

export async function resetAdminPasswordByToken(
  pool: Db,
  rawToken: string,
  newPassword: string,
  actor: AuditActor,
): Promise<AdminUser> {
  const settings = await getSettings(pool);
  const policyErrors = validatePassword(newPassword, settings);
  if (policyErrors.length > 0) {
    throw new PasswordPolicyError(policyErrors);
  }
  const passwordHash = await hashPassword(newPassword);
  const now = new Date();

  return runInTransaction(pool, async (client) => {
    const consumed = await consumeOneTimeToken(client, rawToken, 'admin_password_reset');
    if (consumed.subjectType !== 'admin') {
      throw new InvalidOneTimeTokenError();
    }
    const existing = await getAdminRowForUpdate(client, consumed.subjectId);
    if (!existing) {
      throw new InvalidOneTimeTokenError();
    }
    const updated = await client.query<AdminRow>(
      `UPDATE admin_users
          SET password_hash = $2,
              failed_login_count = 0,
              locked_until = NULL,
              updated_at = now()
        WHERE id = $1
        RETURNING ${ADMIN_COLUMNS}`,
      [existing.id, passwordHash],
    );
    const row = updated.rows[0];
    if (!row) {
      throw new InvalidOneTimeTokenError();
    }
    const admin = mapAdminRow(row);
    await writeAudit(client, {
      eventType: 'admin.password_reset',
      result: 'success',
      actor,
      targetType: 'admin',
      targetId: admin.id,
      metadata: {
        adminId: admin.id,
        status: admin.status,
        purpose: 'admin_password_reset',
      },
    });
    await revokeAllAdminSessionsInTx(client, admin.id, actor, 'password_reset', now);
    return admin;
  });
}

export async function changeAdminPassword(
  pool: Db,
  adminId: string,
  currentPassword: string,
  newPassword: string,
  actor: AuditActor,
): Promise<void> {
  if (!isUuid(adminId)) {
    throw new AdminNotFoundError();
  }
  const settings = await getSettings(pool);
  const now = new Date();

  await runInTransaction(pool, async (client) => {
    const existing = await getAdminRowForUpdate(client, adminId);
    if (!existing) {
      throw new AdminNotFoundError();
    }
    if (
      !existing.password_hash ||
      !(await verifyPassword(existing.password_hash, currentPassword))
    ) {
      throw new InvalidCurrentPasswordError();
    }
    const policyErrors = validatePassword(newPassword, settings);
    if (policyErrors.length > 0) {
      throw new PasswordPolicyError(policyErrors);
    }
    const passwordHash = await hashPassword(newPassword);
    await client.query(
      `UPDATE admin_users
          SET password_hash = $2, updated_at = now()
        WHERE id = $1`,
      [adminId, passwordHash],
    );
    await writeAudit(client, {
      eventType: 'admin.password_changed',
      result: 'success',
      actor,
      targetType: 'admin',
      targetId: adminId,
      metadata: { adminId },
    });
    await revokeAllAdminSessionsInTx(client, adminId, actor, 'password_changed', now);
  });
}

export interface AuthenticateAdminInput {
  email: string;
  password: string;
  ip: string | null;
  userAgent?: string | null;
  requestId?: string | null;
}

export type AdminLoginFailureReason =
  | 'invalid_credentials'
  | 'locked'
  | 'disabled'
  | 'rate_limited';

export type AdminLoginResult =
  | { ok: true; admin: AdminUser }
  | { ok: false; reason: AdminLoginFailureReason };

function normalizeLoginIdentifier(email: string): {
  normalized: string | null;
  hashed: string;
} {
  try {
    const normalized = normalizeEmail(email);
    return { normalized, hashed: identifierHash(normalized) };
  } catch {
    const fallback = typeof email === 'string' ? email.trim().toLowerCase() : '';
    return { normalized: null, hashed: identifierHash(fallback) };
  }
}

async function checkAdminPassword(admin: AdminUser, password: string): Promise<boolean> {
  if (admin.passwordHash !== null) {
    return verifyPassword(admin.passwordHash, password);
  }
  await dummyVerifyPassword(password);
  return false;
}

interface AdminLoginAuditParams {
  result: AuditResult;
  reason: string;
  targetId: string | null;
  input: AuthenticateAdminInput;
}

async function writeAdminLoginAudit(db: Db, params: AdminLoginAuditParams): Promise<void> {
  const { input } = params;
  const actor: AuditActor =
    params.result === 'success' && params.targetId !== null
      ? {
          type: 'admin',
          id: params.targetId,
          ip: input.ip,
          userAgent: input.userAgent ?? null,
          requestId: input.requestId ?? null,
        }
      : {
          type: 'anonymous',
          id: null,
          ip: input.ip,
          userAgent: input.userAgent ?? null,
          requestId: input.requestId ?? null,
        };
  await writeAudit(db, {
    eventType: 'admin.login',
    result: params.result,
    actor,
    targetType: params.targetId !== null ? 'admin' : null,
    targetId: params.targetId,
    metadata: { reason: params.reason },
  });
}

/**
 * Authenticates an admin by email and password using the same IP rate limiting and per-account
 * lockout rules as end users. Never creates a session; callers establish sessions separately.
 */
export async function authenticateAdmin(
  pool: Db,
  input: AuthenticateAdminInput,
): Promise<AdminLoginResult> {
  const settings = await getSettings(pool);
  const now = new Date();
  const { normalized, hashed } = normalizeLoginIdentifier(input.email);

  const failures = await countRecentFailures(pool, {
    ip: input.ip,
    identifierHash: hashed,
    windowMinutes: settings.ipFailureWindowMinutes,
    now,
  });
  if (failures.byIp >= settings.ipFailureLimit) {
    await writeAdminLoginAudit(pool, {
      result: 'denied',
      reason: 'rate_limited',
      targetId: null,
      input,
    });
    return { ok: false, reason: 'rate_limited' };
  }

  const admin = normalized !== null ? await findAdminByEmail(pool, normalized) : null;
  if (!admin) {
    await dummyVerifyPassword(input.password);
    await runInTransaction(pool, async (client) => {
      await recordLoginFailure(client, { ip: input.ip, identifierHash: hashed, now });
      await writeAdminLoginAudit(client, {
        result: 'failure',
        reason: 'invalid_credentials',
        targetId: null,
        input,
      });
    });
    return { ok: false, reason: 'invalid_credentials' };
  }

  if (admin.status !== 'active') {
    // Burn an equivalent password hash check so disabled/pending accounts are not distinguishable by timing.
    await checkAdminPassword(admin, input.password);
    await writeAdminLoginAudit(pool, {
      result: 'denied',
      reason: 'disabled',
      targetId: admin.id,
      input,
    });
    return { ok: false, reason: 'disabled' };
  }

  if (admin.lockedUntil !== null && admin.lockedUntil.getTime() > now.getTime()) {
    // Burn an equivalent password hash check so locked accounts are not distinguishable by timing.
    await checkAdminPassword(admin, input.password);
    await writeAdminLoginAudit(pool, {
      result: 'denied',
      reason: 'locked',
      targetId: admin.id,
      input,
    });
    return { ok: false, reason: 'locked' };
  }

  const passwordMatches = await checkAdminPassword(admin, input.password);

  if (passwordMatches) {
    return runInTransaction(pool, async (client): Promise<AdminLoginResult> => {
      const current = await getAdminRowForUpdate(client, admin.id);
      if (!current || current.status !== 'active') {
        await writeAdminLoginAudit(client, {
          result: 'denied',
          reason: 'disabled',
          targetId: admin.id,
          input,
        });
        return { ok: false, reason: 'disabled' };
      }
      if (
        current.locked_until !== null &&
        toDate(current.locked_until).getTime() > now.getTime()
      ) {
        await writeAdminLoginAudit(client, {
          result: 'denied',
          reason: 'locked',
          targetId: admin.id,
          input,
        });
        return { ok: false, reason: 'locked' };
      }

      const updated = await client.query<AdminRow>(
        `UPDATE admin_users
            SET failed_login_count = 0,
                locked_until = NULL,
                last_login_at = $2,
                updated_at = now()
          WHERE id = $1
          RETURNING ${ADMIN_COLUMNS}`,
        [admin.id, now],
      );
      const row = updated.rows[0];
      if (!row) {
        await writeAdminLoginAudit(client, {
          result: 'denied',
          reason: 'disabled',
          targetId: admin.id,
          input,
        });
        return { ok: false, reason: 'disabled' };
      }
      const updatedAdmin = mapAdminRow(row);
      await writeAdminLoginAudit(client, {
        result: 'success',
        reason: 'success',
        targetId: updatedAdmin.id,
        input,
      });
      return { ok: true, admin: updatedAdmin };
    });
  }

  return runInTransaction(pool, async (client): Promise<AdminLoginResult> => {
    const current = await client.query<{
      failed_login_count: number;
      status: AdminStatus;
      locked_until: Date | string | null;
    }>(
      `SELECT failed_login_count, status, locked_until
         FROM admin_users
        WHERE id = $1
        FOR UPDATE`,
      [admin.id],
    );
    const row = current.rows[0];
    if (!row || row.status !== 'active') {
      await recordLoginFailure(client, { ip: input.ip, identifierHash: hashed, now });
      await writeAdminLoginAudit(client, {
        result: 'denied',
        reason: 'disabled',
        targetId: admin.id,
        input,
      });
      return { ok: false, reason: 'disabled' };
    }

    if (row.locked_until !== null && toDate(row.locked_until).getTime() > now.getTime()) {
      // The account was locked concurrently after our initial state check; do not extend the lock.
      await writeAdminLoginAudit(client, {
        result: 'denied',
        reason: 'locked',
        targetId: admin.id,
        input,
      });
      return { ok: false, reason: 'locked' };
    }

    const nextCount = Number(row.failed_login_count) + 1;
    const nextLockedUntil =
      nextCount >= settings.maxFailedAttempts
        ? new Date(now.getTime() + settings.lockoutMinutes * 60_000)
        : row.locked_until;

    await client.query(
      `UPDATE admin_users
          SET failed_login_count = $2,
              locked_until = $3,
              updated_at = now()
        WHERE id = $1`,
      [admin.id, nextCount, nextLockedUntil],
    );
    await recordLoginFailure(client, { ip: input.ip, identifierHash: hashed, now });
    await writeAdminLoginAudit(client, {
      result: 'failure',
      reason: 'invalid_credentials',
      targetId: admin.id,
      input,
    });
    return { ok: false, reason: 'invalid_credentials' };
  });
}

export async function setAdminDisabled(
  pool: Db,
  adminId: string,
  disabled: boolean,
  actor: AuditActor,
): Promise<AdminUser> {
  if (!isUuid(adminId)) {
    throw new AdminNotFoundError();
  }
  const now = new Date();
  return runInTransaction(pool, async (client) => {
    await acquireAdminLock(client);
    const existing = await getAdminRowForUpdate(client, adminId);
    if (!existing) {
      throw new AdminNotFoundError();
    }

    if (disabled) {
      if (existing.status !== 'active') {
        throw new AdminStateError('只有已激活的管理员才能禁用');
      }
      if (existing.password_hash !== null) {
        const others = await client.query<{ count: number }>(
          `SELECT count(*)::int AS count
             FROM admin_users
            WHERE id <> $1 AND role = 'super_admin' AND status = 'active'
              AND password_hash IS NOT NULL`,
          [adminId],
        );
        if (Number(others.rows[0]?.count ?? 0) === 0) {
          throw new LastAdminError();
        }
      }
    } else {
      if (existing.status !== 'disabled') {
        throw new AdminStateError('只有已禁用的管理员才能启用');
      }
      if (existing.password_hash === null) {
        throw new AdminStateError('未设置密码的管理员不能启用');
      }
    }

    const nextStatus: AdminStatus = disabled ? 'disabled' : 'active';
    const updated = await client.query<AdminRow>(
      `UPDATE admin_users
          SET status = $2,
              failed_login_count = 0,
              locked_until = NULL,
              updated_at = now()
        WHERE id = $1
        RETURNING ${ADMIN_COLUMNS}`,
      [adminId, nextStatus],
    );
    const row = updated.rows[0];
    if (!row) {
      throw new AdminNotFoundError();
    }
    const admin = mapAdminRow(row);
    await writeAudit(client, {
      eventType: disabled ? 'admin.disabled' : 'admin.enabled',
      result: 'success',
      actor,
      targetType: 'admin',
      targetId: admin.id,
      metadata: { adminId: admin.id, status: admin.status, changedFields: ['status'] },
    });
    if (disabled) {
      await revokeAllAdminSessionsInTx(client, admin.id, actor, 'admin_disabled', now);
    }
    return admin;
  });
}
