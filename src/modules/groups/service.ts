import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { withTransaction, type Db } from '../../db/pool.js';
import { writeAudit, type AuditActor } from '../audit/service.js';
import {
  UserNotFoundError,
  isUuid,
  type User,
  type UserStatus,
} from '../accounts/users.js';

export interface Group {
  id: string;
  name: string;
  description: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface CreateGroupInput {
  name: string;
  description?: string | null;
}

export interface UpdateGroupInput {
  name?: string;
  description?: string | null;
}

export class GroupValidationError extends Error {
  constructor(message = '分组信息不合法') {
    super(message);
    this.name = 'GroupValidationError';
  }
}

export class GroupConflictError extends Error {
  constructor(message = '分组名称已存在') {
    super(message);
    this.name = 'GroupConflictError';
  }
}

export class GroupNotFoundError extends Error {
  constructor(message = '分组不存在') {
    super(message);
    this.name = 'GroupNotFoundError';
  }
}

export class GroupMemberConflictError extends Error {
  constructor(message = '用户已在分组中') {
    super(message);
    this.name = 'GroupMemberConflictError';
  }
}

export class GroupMemberNotFoundError extends Error {
  constructor(message = '用户不在该分组中') {
    super(message);
    this.name = 'GroupMemberNotFoundError';
  }
}

const GROUP_COLUMNS = 'id, name, description, created_at, updated_at';

const USER_COLUMNS = `u.id, u.organization_id, u.email, u.email_normalized, u.email_verified,
  u.display_name, u.status, u.password_hash, u.password_changed_at, u.failed_login_count,
  u.locked_until, u.last_login_at, u.created_at, u.updated_at, u.deleted_at`;

interface GroupRow {
  id: string;
  name: string;
  description: string | null;
  created_at: Date | string;
  updated_at: Date | string;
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

function mapGroupRow(row: GroupRow): Group {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    createdAt: toDate(row.created_at),
    updatedAt: toDate(row.updated_at),
  };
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

function hasControlChar(value: string): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function normalizeName(value: unknown): string {
  if (typeof value !== 'string') {
    throw new GroupValidationError('分组名称不能为空');
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || hasControlChar(trimmed)) {
    throw new GroupValidationError('分组名称不能为空');
  }
  return trimmed;
}

function normalizeDescription(value: unknown): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'string') {
    throw new GroupValidationError('分组描述格式不正确');
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function escapeLike(value: string): string {
  return value.replace(/[!%_]/g, (char) => `!${char}`);
}

export async function createGroup(
  pool: Db,
  input: CreateGroupInput,
  actor: AuditActor,
): Promise<Group> {
  const name = normalizeName(input.name);
  const description = normalizeDescription(input.description);

  try {
    return await runInTransaction(pool, async (client) => {
      const inserted = await client.query<GroupRow>(
        `INSERT INTO groups (id, name, description)
         VALUES ($1, $2, $3)
         RETURNING ${GROUP_COLUMNS}`,
        [randomUUID(), name, description],
      );
      const row = inserted.rows[0];
      if (!row) {
        throw new Error('failed to create group');
      }
      const group = mapGroupRow(row);
      await writeAudit(client, {
        eventType: 'group.created',
        result: 'success',
        actor,
        targetType: 'group',
        targetId: group.id,
        metadata: {
          groupId: group.id,
          groupName: group.name,
        },
      });
      return group;
    });
  } catch (error) {
    if (isUniqueViolation(error)) {
      throw new GroupConflictError();
    }
    throw error;
  }
}

export async function updateGroup(
  pool: Db,
  id: string,
  patch: UpdateGroupInput,
  actor: AuditActor,
): Promise<Group> {
  if (!isUuid(id)) {
    throw new GroupNotFoundError();
  }
  const nextName = patch.name !== undefined ? normalizeName(patch.name) : undefined;
  const nextDescription =
    patch.description !== undefined ? normalizeDescription(patch.description) : undefined;

  try {
    return await runInTransaction(pool, async (client) => {
      const existingResult = await client.query<GroupRow>(
        `SELECT ${GROUP_COLUMNS} FROM groups WHERE id = $1 FOR UPDATE`,
        [id],
      );
      const existingRow = existingResult.rows[0];
      if (!existingRow) {
        throw new GroupNotFoundError();
      }
      const existing = mapGroupRow(existingRow);

      const name = nextName ?? existing.name;
      const description =
        nextDescription !== undefined ? nextDescription : existing.description;
      const changedFields: string[] = [];
      if (name !== existing.name) changedFields.push('name');
      if (description !== existing.description) changedFields.push('description');

      const updatedResult = await client.query<GroupRow>(
        `UPDATE groups
            SET name = $2, description = $3, updated_at = now()
          WHERE id = $1
          RETURNING ${GROUP_COLUMNS}`,
        [id, name, description],
      );
      const updatedRow = updatedResult.rows[0];
      if (!updatedRow) {
        throw new GroupNotFoundError();
      }
      const updated = mapGroupRow(updatedRow);
      await writeAudit(client, {
        eventType: 'group.updated',
        result: 'success',
        actor,
        targetType: 'group',
        targetId: updated.id,
        metadata: {
          groupId: updated.id,
          groupName: updated.name,
          changedFields,
        },
      });
      return updated;
    });
  } catch (error) {
    if (isUniqueViolation(error)) {
      throw new GroupConflictError();
    }
    throw error;
  }
}

export async function deleteGroup(pool: Db, id: string, actor: AuditActor): Promise<void> {
  if (!isUuid(id)) {
    throw new GroupNotFoundError();
  }
  const normalizedId = id.toLowerCase();
  await runInTransaction(pool, async (client) => {
    const existingResult = await client.query<GroupRow>(
      `SELECT ${GROUP_COLUMNS} FROM groups WHERE id = $1 FOR UPDATE`,
      [normalizedId],
    );
    const existingRow = existingResult.rows[0];
    if (!existingRow) {
      throw new GroupNotFoundError();
    }
    // ON DELETE CASCADE removes group_members.
    await client.query('DELETE FROM groups WHERE id = $1', [normalizedId]);
    // application_assignments.subject_id is polymorphic (no FK); remove stale group grants.
    await client.query(
      `DELETE FROM application_assignments
        WHERE subject_type = 'group' AND subject_id = $1`,
      [normalizedId],
    );
    await writeAudit(client, {
      eventType: 'group.deleted',
      result: 'success',
      actor,
      targetType: 'group',
      targetId: existingRow.id,
      metadata: {
        groupId: existingRow.id,
        groupName: existingRow.name,
      },
    });
  });
}

export async function listGroups(pool: Db, q?: string): Promise<Group[]> {
  const trimmed = q?.trim();
  if (trimmed) {
    const pattern = `%${escapeLike(trimmed.toLowerCase())}%`;
    const result = await pool.query<GroupRow>(
      `SELECT ${GROUP_COLUMNS} FROM groups
        WHERE name ILIKE $1 ESCAPE '!'
        ORDER BY name ASC, id ASC`,
      [pattern],
    );
    return result.rows.map(mapGroupRow);
  }
  const result = await pool.query<GroupRow>(
    `SELECT ${GROUP_COLUMNS} FROM groups ORDER BY name ASC, id ASC`,
  );
  return result.rows.map(mapGroupRow);
}

export async function getGroupWithMembers(
  pool: Db,
  id: string,
): Promise<{ group: Group; members: User[] }> {
  if (!isUuid(id)) {
    throw new GroupNotFoundError();
  }
  const groupResult = await pool.query<GroupRow>(
    `SELECT ${GROUP_COLUMNS} FROM groups WHERE id = $1`,
    [id],
  );
  const groupRow = groupResult.rows[0];
  if (!groupRow) {
    throw new GroupNotFoundError();
  }
  const membersResult = await pool.query<UserRow>(
    `SELECT ${USER_COLUMNS}
       FROM group_members gm
       JOIN users u ON u.id = gm.user_id
      WHERE gm.group_id = $1 AND u.deleted_at IS NULL
      ORDER BY u.email_normalized ASC, u.id ASC`,
    [id],
  );
  return {
    group: mapGroupRow(groupRow),
    members: membersResult.rows.map(mapUserRow),
  };
}

export async function addGroupMember(
  pool: Db,
  groupId: string,
  userId: string,
  actor: AuditActor,
): Promise<void> {
  if (!isUuid(groupId)) {
    throw new GroupNotFoundError();
  }
  if (!isUuid(userId)) {
    throw new UserNotFoundError();
  }
  try {
    await runInTransaction(pool, async (client) => {
      const groupResult = await client.query<GroupRow>(
        `SELECT ${GROUP_COLUMNS} FROM groups WHERE id = $1 FOR UPDATE`,
        [groupId],
      );
      const group = groupResult.rows[0];
      if (!group) {
        throw new GroupNotFoundError();
      }
      const userResult = await client.query<{ id: string }>(
        'SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL',
        [userId],
      );
      if ((userResult.rowCount ?? 0) === 0) {
        throw new UserNotFoundError();
      }
      await client.query(
        `INSERT INTO group_members (group_id, user_id)
         VALUES ($1, $2)`,
        [groupId, userId],
      );
      await writeAudit(client, {
        eventType: 'group.member_added',
        result: 'success',
        actor,
        targetType: 'group',
        targetId: group.id,
        metadata: {
          groupId: group.id,
          groupName: group.name,
          userId,
        },
      });
    });
  } catch (error) {
    if (isUniqueViolation(error)) {
      throw new GroupMemberConflictError();
    }
    throw error;
  }
}

export async function removeGroupMember(
  pool: Db,
  groupId: string,
  userId: string,
  actor: AuditActor,
): Promise<void> {
  if (!isUuid(groupId)) {
    throw new GroupNotFoundError();
  }
  if (!isUuid(userId)) {
    throw new GroupMemberNotFoundError();
  }
  await runInTransaction(pool, async (client) => {
    const groupResult = await client.query<GroupRow>(
      `SELECT ${GROUP_COLUMNS} FROM groups WHERE id = $1 FOR UPDATE`,
      [groupId],
    );
    const group = groupResult.rows[0];
    if (!group) {
      throw new GroupNotFoundError();
    }
    const deleted = await client.query(
      `DELETE FROM group_members WHERE group_id = $1 AND user_id = $2`,
      [groupId, userId],
    );
    if ((deleted.rowCount ?? 0) === 0) {
      throw new GroupMemberNotFoundError();
    }
    await writeAudit(client, {
      eventType: 'group.member_removed',
      result: 'success',
      actor,
      targetType: 'group',
      targetId: group.id,
      metadata: {
        groupId: group.id,
        groupName: group.name,
        userId,
      },
    });
  });
}
