import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { withTransaction, type Db } from '../../db/pool.js';
import { writeAudit, type AuditActor } from '../audit/service.js';
import { getSettings } from '../settings/service.js';
import { hashPassword, validatePassword, verifyPassword } from './password.js';
import {
  InvalidOneTimeTokenError,
  consumeOneTimeToken,
  issueOneTimeToken,
  type IssuedOneTimeToken,
} from './one-time-tokens.js';

export { InvalidOneTimeTokenError } from './one-time-tokens.js';
export type { IssuedOneTimeToken } from './one-time-tokens.js';

export type UserStatus = 'pending_activation' | 'active' | 'disabled' | 'locked';

export interface User {
  id: string;
  organizationId: string;
  email: string;
  emailNormalized: string;
  emailVerified: boolean;
  displayName: string;
  status: UserStatus;
  passwordHash: string | null;
  passwordChangedAt: Date | null;
  failedLoginCount: number;
  lockedUntil: Date | null;
  lastLoginAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
  deletedAt: Date | null;
}

export class InvalidEmailError extends Error {
  constructor(message = '邮箱格式不正确') {
    super(message);
    this.name = 'InvalidEmailError';
  }
}

export class EmailConflictError extends Error {
  constructor(message = '该邮箱已被使用') {
    super(message);
    this.name = 'EmailConflictError';
  }
}

export class UserNotFoundError extends Error {
  constructor(message = '用户不存在') {
    super(message);
    this.name = 'UserNotFoundError';
  }
}

export class UserStateError extends Error {
  constructor(message = '用户当前状态不允许该操作') {
    super(message);
    this.name = 'UserStateError';
  }
}

export class PasswordPolicyError extends Error {
  readonly errors: string[];

  constructor(errors: string[] | string) {
    const list = Array.isArray(errors) ? errors : [errors];
    super(list.length > 0 ? list.join('；') : '密码不符合安全策略');
    this.name = 'PasswordPolicyError';
    this.errors = list;
  }
}

export class InvalidCurrentPasswordError extends Error {
  constructor(message = '当前密码不正确') {
    super(message);
    this.name = 'InvalidCurrentPasswordError';
  }
}

const USER_COLUMNS = `id, organization_id, email, email_normalized, email_verified, display_name,
  status, password_hash, password_changed_at, failed_login_count, locked_until, last_login_at,
  created_at, updated_at, deleted_at`;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const ACTIVATION_TOKEN_TTL_SECONDS = 24 * 60 * 60;
const PASSWORD_RESET_TOKEN_TTL_SECONDS = 60 * 60;

const DEFAULT_PAGE_SIZE = 20;
const MAX_PAGE_SIZE = 100;

export function isUuid(value: string): boolean {
  return UUID_PATTERN.test(value);
}

/**
 * Trims, normalizes to NFKC, lowercases, and validates an email address.
 * Throws InvalidEmailError for malformed input (missing/duplicate @, whitespace, control chars).
 */
export function normalizeEmail(email: string): string {
  if (typeof email !== 'string') {
    throw new InvalidEmailError();
  }
  const normalized = email.normalize('NFKC').trim().toLowerCase();
  if (normalized.length === 0 || normalized.length > 254) {
    throw new InvalidEmailError();
  }
  if (/\s/.test(normalized) || hasControlChar(normalized)) {
    throw new InvalidEmailError();
  }
  const at = normalized.indexOf('@');
  if (at <= 0 || at !== normalized.lastIndexOf('@') || at === normalized.length - 1) {
    throw new InvalidEmailError();
  }
  return normalized;
}

function hasControlChar(value: string): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function maskEmail(normalizedEmail: string): string {
  const at = normalizedEmail.indexOf('@');
  if (at <= 0) return '***';
  return `${normalizedEmail.slice(0, 1)}***@${normalizedEmail.slice(at + 1)}`;
}

interface UserRow {
  id: string;
  organization_id: string;
  email: string;
  email_normalized: string;
  email_verified: boolean;
  display_name: string;
  status: UserStatus;
  password_hash: string | null;
  password_changed_at: Date | string | null;
  failed_login_count: number;
  locked_until: Date | string | null;
  last_login_at: Date | string | null;
  created_at: Date | string;
  updated_at: Date | string;
  deleted_at: Date | string | null;
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
}

function toNullableDate(value: Date | string | null): Date | null {
  return value === null ? null : toDate(value);
}

function mapUserRow(row: UserRow): User {
  return {
    id: row.id,
    organizationId: row.organization_id,
    email: row.email,
    emailNormalized: row.email_normalized,
    emailVerified: row.email_verified,
    displayName: row.display_name,
    status: row.status,
    passwordHash: row.password_hash,
    passwordChangedAt: toNullableDate(row.password_changed_at),
    failedLoginCount: row.failed_login_count,
    lockedUntil: toNullableDate(row.locked_until),
    lastLoginAt: toNullableDate(row.last_login_at),
    createdAt: toDate(row.created_at),
    updatedAt: toDate(row.updated_at),
    deletedAt: toNullableDate(row.deleted_at),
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

async function resolveCreatedByAdminId(db: Db, actor: AuditActor): Promise<string | null> {
  if (actor.type !== 'admin' || !actor.id || !isUuid(actor.id)) {
    return null;
  }
  const result = await db.query('SELECT 1 FROM admin_users WHERE id = $1', [actor.id]);
  return (result.rowCount ?? 0) > 0 ? actor.id : null;
}

async function getUserRowForUpdate(client: Db, id: string): Promise<UserRow | null> {
  const result = await client.query<UserRow>(
    `SELECT ${USER_COLUMNS} FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`,
    [id],
  );
  return result.rows[0] ?? null;
}

export interface CreateUserInput {
  email: string;
  displayName: string;
}

export interface UpdateUserProfileInput {
  email?: string;
  displayName?: string;
}

export interface UserListFilter {
  q?: string;
  status?: UserStatus;
  page?: number;
  pageSize?: number;
}

export interface UserListResult {
  items: User[];
  total: number;
  page: number;
  pageSize: number;
}

function escapeLike(value: string): string {
  return value.replace(/[!%_]/g, (char) => `!${char}`);
}

export async function createUser(
  pool: Db,
  input: CreateUserInput,
  actor: AuditActor,
): Promise<User> {
  const emailNormalized = normalizeEmail(input.email);
  const displayName = input.displayName.trim();

  try {
    return await runInTransaction(pool, async (client) => {
      const inserted = await client.query<UserRow>(
        `INSERT INTO users (id, email, email_normalized, email_verified, display_name, status)
         VALUES ($1, $2, $3, false, $4, 'pending_activation')
         RETURNING ${USER_COLUMNS}`,
        [randomUUID(), emailNormalized, emailNormalized, displayName],
      );
      const row = inserted.rows[0];
      if (!row) {
        throw new Error('failed to create user');
      }
      const user = mapUserRow(row);
      await writeAudit(client, {
        eventType: 'user.created',
        result: 'success',
        actor,
        targetType: 'user',
        targetId: user.id,
        metadata: {
          status: user.status,
          emailMasked: maskEmail(emailNormalized),
          displayName,
        },
      });
      return user;
    });
  } catch (error) {
    if (isUniqueViolation(error)) {
      throw new EmailConflictError();
    }
    throw error;
  }
}

export async function getUserById(pool: Db, id: string): Promise<User | null> {
  if (!isUuid(id)) {
    return null;
  }
  const result = await pool.query<UserRow>(
    `SELECT ${USER_COLUMNS} FROM users WHERE id = $1 AND deleted_at IS NULL`,
    [id],
  );
  const row = result.rows[0];
  return row ? mapUserRow(row) : null;
}

/**
 * Looks up a user by normalized email. Prefers non-deleted accounts; when only a soft-deleted
 * account exists it is returned (status disabled, deletedAt set) so authentication can reject it.
 */
export async function findUserByEmail(pool: Db, email: string): Promise<User | null> {
  const emailNormalized = normalizeEmail(email);
  const result = await pool.query<UserRow>(
    `SELECT ${USER_COLUMNS} FROM users
      WHERE email_normalized = $1
      ORDER BY (deleted_at IS NULL) DESC, created_at DESC
      LIMIT 1`,
    [emailNormalized],
  );
  const row = result.rows[0];
  return row ? mapUserRow(row) : null;
}

export async function listUsers(pool: Db, filter: UserListFilter = {}): Promise<UserListResult> {
  const conditions = ['deleted_at IS NULL'];
  const params: unknown[] = [];

  const addCondition = (clause: (placeholder: string) => string, value: unknown): void => {
    params.push(value);
    conditions.push(clause(`$${params.length}`));
  };

  if (filter.status) {
    addCondition((placeholder) => `status = ${placeholder}`, filter.status);
  }
  const q = filter.q?.trim();
  if (q) {
    const pattern = `%${escapeLike(q.toLowerCase())}%`;
    addCondition(
      (placeholder) =>
        `(email_normalized ILIKE ${placeholder} ESCAPE '!' OR display_name ILIKE ${placeholder} ESCAPE '!')`,
      pattern,
    );
  }

  const requestedPage = filter.page ?? 1;
  const page = Number.isFinite(requestedPage) ? Math.max(1, Math.trunc(requestedPage)) : 1;
  const requestedPageSize = filter.pageSize ?? DEFAULT_PAGE_SIZE;
  const pageSize = Number.isFinite(requestedPageSize)
    ? Math.min(MAX_PAGE_SIZE, Math.max(1, Math.trunc(requestedPageSize)))
    : DEFAULT_PAGE_SIZE;
  const offset = (page - 1) * pageSize;

  const whereClause = `WHERE ${conditions.join(' AND ')}`;
  const countResult = await pool.query<{ total: number }>(
    `SELECT count(*)::int AS total FROM users ${whereClause}`,
    params,
  );
  const total = Number(countResult.rows[0]?.total ?? 0);

  const rowsResult = await pool.query<UserRow>(
    `SELECT ${USER_COLUMNS} FROM users
      ${whereClause}
      ORDER BY created_at DESC, id DESC
      LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
    [...params, pageSize, offset],
  );

  return {
    items: rowsResult.rows.map(mapUserRow),
    total,
    page,
    pageSize,
  };
}

export async function updateUserProfile(
  pool: Db,
  id: string,
  input: UpdateUserProfileInput,
  actor: AuditActor,
): Promise<User> {
  if (!isUuid(id)) {
    throw new UserNotFoundError();
  }
  const nextEmail = input.email !== undefined ? normalizeEmail(input.email) : undefined;
  const nextDisplayName =
    input.displayName !== undefined ? input.displayName.trim() : undefined;

  try {
    return await runInTransaction(pool, async (client) => {
      const existing = await getUserRowForUpdate(client, id);
      if (!existing) {
        throw new UserNotFoundError();
      }

      const emailToStore = nextEmail ?? existing.email_normalized;
      const displayNameToStore = nextDisplayName ?? existing.display_name;
      const changedFields: string[] = [];
      if (nextEmail !== undefined && nextEmail !== existing.email_normalized) {
        changedFields.push('email');
      }
      if (nextDisplayName !== undefined && nextDisplayName !== existing.display_name) {
        changedFields.push('displayName');
      }

      const updated = await client.query<UserRow>(
        `UPDATE users
            SET email = $2, email_normalized = $3, display_name = $4, updated_at = now()
          WHERE id = $1
          RETURNING ${USER_COLUMNS}`,
        [id, emailToStore, emailToStore, displayNameToStore],
      );
      const row = updated.rows[0];
      if (!row) {
        throw new UserNotFoundError();
      }
      const user = mapUserRow(row);
      await writeAudit(client, {
        eventType: 'user.updated',
        result: 'success',
        actor,
        targetType: 'user',
        targetId: user.id,
        metadata: {
          userId: user.id,
          changedFields,
          ...(nextEmail !== undefined ? { emailMasked: maskEmail(emailToStore) } : {}),
          ...(nextDisplayName !== undefined ? { displayName: displayNameToStore } : {}),
        },
      });
      return user;
    });
  } catch (error) {
    if (isUniqueViolation(error)) {
      throw new EmailConflictError();
    }
    throw error;
  }
}

export async function setUserStatus(
  pool: Db,
  id: string,
  status: 'active' | 'disabled',
  actor: AuditActor,
): Promise<User> {
  if (!isUuid(id)) {
    throw new UserNotFoundError();
  }
  return runInTransaction(pool, async (client) => {
    const existing = await getUserRowForUpdate(client, id);
    if (!existing) {
      throw new UserNotFoundError();
    }
    const updated = await client.query<UserRow>(
      `UPDATE users
          SET status = $2, failed_login_count = 0, locked_until = NULL, updated_at = now()
        WHERE id = $1
        RETURNING ${USER_COLUMNS}`,
      [id, status],
    );
    const row = updated.rows[0];
    if (!row) {
      throw new UserNotFoundError();
    }
    const user = mapUserRow(row);
    await writeAudit(client, {
      eventType: status === 'disabled' ? 'user.disabled' : 'user.enabled',
      result: 'success',
      actor,
      targetType: 'user',
      targetId: user.id,
      metadata: {
        userId: user.id,
        status: user.status,
        changedFields: ['status'],
      },
    });
    return user;
  });
}

export async function unlockUser(pool: Db, id: string, actor: AuditActor): Promise<User> {
  if (!isUuid(id)) {
    throw new UserNotFoundError();
  }
  return runInTransaction(pool, async (client) => {
    const existing = await getUserRowForUpdate(client, id);
    if (!existing) {
      throw new UserNotFoundError();
    }
    const updated = await client.query<UserRow>(
      `UPDATE users
          SET status = CASE WHEN status = 'locked' THEN 'active' ELSE status END,
              failed_login_count = 0,
              locked_until = NULL,
              updated_at = now()
        WHERE id = $1
        RETURNING ${USER_COLUMNS}`,
      [id],
    );
    const row = updated.rows[0];
    if (!row) {
      throw new UserNotFoundError();
    }
    const user = mapUserRow(row);
    await writeAudit(client, {
      eventType: 'user.unlocked',
      result: 'success',
      actor,
      targetType: 'user',
      targetId: user.id,
      metadata: {
        userId: user.id,
        status: user.status,
      },
    });
    return user;
  });
}

export async function softDeleteUser(pool: Db, id: string, actor: AuditActor): Promise<void> {
  if (!isUuid(id)) {
    throw new UserNotFoundError();
  }
  await runInTransaction(pool, async (client) => {
    const existing = await getUserRowForUpdate(client, id);
    if (!existing) {
      throw new UserNotFoundError();
    }
    await client.query(
      `UPDATE users
          SET deleted_at = now(), status = 'disabled', failed_login_count = 0,
              locked_until = NULL, updated_at = now()
        WHERE id = $1`,
      [id],
    );
    await client.query(
      `UPDATE one_time_tokens
          SET consumed_at = now()
        WHERE subject_type = 'user' AND subject_id = $1 AND consumed_at IS NULL`,
      [id],
    );
    await writeAudit(client, {
      eventType: 'user.deleted',
      result: 'success',
      actor,
      targetType: 'user',
      targetId: id,
      metadata: {
        userId: id,
        status: 'disabled',
        emailMasked: maskEmail(existing.email_normalized),
      },
    });
  });
}

export async function issueUserActivationToken(
  pool: Db,
  userId: string,
  actor: AuditActor,
): Promise<IssuedOneTimeToken> {
  if (!isUuid(userId)) {
    throw new UserNotFoundError();
  }
  return runInTransaction(pool, async (client) => {
    const existing = await client.query<{ status: UserStatus }>(
      'SELECT status FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE',
      [userId],
    );
    const row = existing.rows[0];
    if (!row) {
      throw new UserNotFoundError();
    }
    if (row.status !== 'pending_activation') {
      throw new UserStateError('只有待激活用户才能签发激活令牌');
    }
    const createdByAdminId = await resolveCreatedByAdminId(client, actor);
    const issued = await issueOneTimeToken(client, {
      subjectType: 'user',
      subjectId: userId,
      purpose: 'user_activation',
      ttlSeconds: ACTIVATION_TOKEN_TTL_SECONDS,
      createdByAdminId,
    });
    await writeAudit(client, {
      eventType: 'user.activation_issued',
      result: 'success',
      actor,
      targetType: 'user',
      targetId: userId,
      metadata: {
        userId,
        purpose: 'user_activation',
        expiresAt: issued.expiresAt,
        status: row.status,
      },
    });
    return issued;
  });
}

export async function issueUserPasswordResetToken(
  pool: Db,
  userId: string,
  actor: AuditActor,
): Promise<IssuedOneTimeToken> {
  if (!isUuid(userId)) {
    throw new UserNotFoundError();
  }
  return runInTransaction(pool, async (client) => {
    const existing = await client.query<{ status: UserStatus }>(
      'SELECT status FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE',
      [userId],
    );
    const row = existing.rows[0];
    if (!row) {
      throw new UserNotFoundError();
    }
    const createdByAdminId = await resolveCreatedByAdminId(client, actor);
    const issued = await issueOneTimeToken(client, {
      subjectType: 'user',
      subjectId: userId,
      purpose: 'user_password_reset',
      ttlSeconds: PASSWORD_RESET_TOKEN_TTL_SECONDS,
      createdByAdminId,
    });
    await writeAudit(client, {
      eventType: 'user.password_reset_issued',
      result: 'success',
      actor,
      targetType: 'user',
      targetId: userId,
      metadata: {
        userId,
        purpose: 'user_password_reset',
        expiresAt: issued.expiresAt,
        status: row.status,
      },
    });
    return issued;
  });
}

export async function activateUser(
  pool: Db,
  rawToken: string,
  password: string,
  actor: AuditActor,
): Promise<User> {
  const settings = await getSettings(pool);
  const policyErrors = validatePassword(password, settings);
  if (policyErrors.length > 0) {
    throw new PasswordPolicyError(policyErrors);
  }
  const passwordHash = await hashPassword(password);

  return runInTransaction(pool, async (client) => {
    const consumed = await consumeOneTimeToken(client, rawToken, 'user_activation');
    if (consumed.subjectType !== 'user') {
      throw new InvalidOneTimeTokenError();
    }
    const userId = consumed.subjectId;
    const existing = await getUserRowForUpdate(client, userId);
    if (!existing) {
      throw new InvalidOneTimeTokenError();
    }
    if (existing.status !== 'pending_activation') {
      throw new UserStateError('只有待激活用户才能激活');
    }
    const updated = await client.query<UserRow>(
      `UPDATE users
          SET password_hash = $2,
              status = 'active',
              password_changed_at = now(),
              failed_login_count = 0,
              locked_until = NULL,
              updated_at = now()
        WHERE id = $1
        RETURNING ${USER_COLUMNS}`,
      [userId, passwordHash],
    );
    const row = updated.rows[0];
    if (!row) {
      throw new UserNotFoundError();
    }
    const user = mapUserRow(row);
    await writeAudit(client, {
      eventType: 'user.activated',
      result: 'success',
      actor,
      targetType: 'user',
      targetId: user.id,
      metadata: {
        userId: user.id,
        status: user.status,
        purpose: 'user_activation',
      },
    });
    return user;
  });
}

export async function resetUserPasswordByToken(
  pool: Db,
  rawToken: string,
  newPassword: string,
  actor: AuditActor,
): Promise<User> {
  const settings = await getSettings(pool);
  const policyErrors = validatePassword(newPassword, settings);
  if (policyErrors.length > 0) {
    throw new PasswordPolicyError(policyErrors);
  }
  const passwordHash = await hashPassword(newPassword);

  return runInTransaction(pool, async (client) => {
    const consumed = await consumeOneTimeToken(client, rawToken, 'user_password_reset');
    if (consumed.subjectType !== 'user') {
      throw new InvalidOneTimeTokenError();
    }
    const userId = consumed.subjectId;
    const existing = await getUserRowForUpdate(client, userId);
    if (!existing) {
      throw new InvalidOneTimeTokenError();
    }
    const updated = await client.query<UserRow>(
      `UPDATE users
          SET password_hash = $2,
              status = CASE WHEN status = 'locked' THEN 'active' ELSE status END,
              failed_login_count = 0,
              locked_until = NULL,
              password_changed_at = now(),
              updated_at = now()
        WHERE id = $1
        RETURNING ${USER_COLUMNS}`,
      [userId, passwordHash],
    );
    const row = updated.rows[0];
    if (!row) {
      throw new UserNotFoundError();
    }
    const user = mapUserRow(row);
    await writeAudit(client, {
      eventType: 'user.password_reset',
      result: 'success',
      actor,
      targetType: 'user',
      targetId: user.id,
      metadata: {
        userId: user.id,
        status: user.status,
        purpose: 'user_password_reset',
      },
    });
    return user;
  });
}

export async function changeUserPassword(
  pool: Db,
  userId: string,
  currentPassword: string,
  newPassword: string,
  actor: AuditActor,
): Promise<void> {
  if (!isUuid(userId)) {
    throw new UserNotFoundError();
  }
  const settings = await getSettings(pool);

  await runInTransaction(pool, async (client) => {
    const existing = await getUserRowForUpdate(client, userId);
    if (!existing) {
      throw new UserNotFoundError();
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
      `UPDATE users
          SET password_hash = $2, password_changed_at = now(), updated_at = now()
        WHERE id = $1`,
      [userId, passwordHash],
    );
    await writeAudit(client, {
      eventType: 'user.password_changed',
      result: 'success',
      actor,
      targetType: 'user',
      targetId: userId,
      metadata: {
        userId,
      },
    });
  });
}
