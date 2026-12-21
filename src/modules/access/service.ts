import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { withTransaction, type Db } from '../../db/pool.js';
import { writeAudit, type AuditActor } from '../audit/service.js';
import { UserNotFoundError, isUuid } from '../accounts/users.js';
import { ClientNotFoundError } from '../clients/service.js';
import { GroupNotFoundError } from '../groups/service.js';

export type AssignmentSubjectType = 'all' | 'group' | 'user';

export type AssignmentInput =
  | { subjectType: 'all' }
  | { subjectType: 'group'; groupId: string }
  | { subjectType: 'user'; userId: string };

export interface ClientAssignment {
  subjectType: AssignmentSubjectType;
  subjectId: string;
}

export class AccessValidationError extends Error {
  constructor(message = '访问分配不合法') {
    super(message);
    this.name = 'AccessValidationError';
  }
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

async function resolveCreatedByAdminId(db: Db, actor: AuditActor): Promise<string | null> {
  if (actor.type !== 'admin' || typeof actor.id !== 'string' || !isUuid(actor.id)) {
    return null;
  }
  const result = await db.query('SELECT 1 FROM admin_users WHERE id = $1', [actor.id]);
  return (result.rowCount ?? 0) > 0 ? actor.id : null;
}

function normalizeAssignments(assignments: readonly AssignmentInput[]): ClientAssignment[] {
  if (!Array.isArray(assignments)) {
    throw new AccessValidationError('访问分配列表格式不正确');
  }
  const normalized: ClientAssignment[] = [];
  const seen = new Set<string>();
  for (const assignment of assignments) {
    if (typeof assignment !== 'object' || assignment === null) {
      throw new AccessValidationError();
    }
    let subjectType: AssignmentSubjectType;
    let subjectId: string;
    switch (assignment.subjectType) {
      case 'all':
        subjectType = 'all';
        subjectId = '';
        break;
      case 'group':
        if (typeof assignment.groupId !== 'string' || !isUuid(assignment.groupId)) {
          throw new AccessValidationError('分组分配缺少有效的分组 ID');
        }
        subjectType = 'group';
        subjectId = assignment.groupId.toLowerCase();
        break;
      case 'user':
        if (typeof assignment.userId !== 'string' || !isUuid(assignment.userId)) {
          throw new AccessValidationError('用户分配缺少有效的用户 ID');
        }
        subjectType = 'user';
        subjectId = assignment.userId.toLowerCase();
        break;
      default:
        throw new AccessValidationError('不支持的访问分配类型');
    }
    const key = `${subjectType}:${subjectId}`;
    if (!seen.has(key)) {
      seen.add(key);
      normalized.push({ subjectType, subjectId });
    }
  }
  return normalized;
}

export async function setClientAssignments(
  pool: Db,
  clientDbId: string,
  assignments: AssignmentInput[],
  actor: AuditActor,
): Promise<void> {
  if (!isUuid(clientDbId)) {
    throw new ClientNotFoundError();
  }
  const normalizedClientDbId = clientDbId.toLowerCase();
  const normalized = normalizeAssignments(assignments);
  const groupIds = normalized
    .filter((item) => item.subjectType === 'group')
    .map((item) => item.subjectId);
  const userIds = normalized
    .filter((item) => item.subjectType === 'user')
    .map((item) => item.subjectId);

  await runInTransaction(pool, async (client) => {
    const clientResult = await client.query<{ id: string; client_id: string; name: string }>(
      'SELECT id, client_id, name FROM clients WHERE id = $1 FOR UPDATE',
      [normalizedClientDbId],
    );
    const clientRow = clientResult.rows[0];
    if (!clientRow) {
      throw new ClientNotFoundError();
    }

    if (groupIds.length > 0) {
      // FOR KEY SHARE serializes with deleteGroup's FOR UPDATE lock on the same group row.
      const existingGroups = await client.query<{ id: string }>(
        'SELECT id FROM groups WHERE id = ANY($1::uuid[]) FOR KEY SHARE',
        [groupIds],
      );
      const found = new Set(existingGroups.rows.map((row) => row.id.toLowerCase()));
      if (groupIds.some((id) => !found.has(id))) {
        throw new GroupNotFoundError();
      }
    }

    if (userIds.length > 0) {
      const existingUsers = await client.query<{ id: string }>(
        `SELECT id FROM users
          WHERE id = ANY($1::uuid[]) AND deleted_at IS NULL
          FOR KEY SHARE`,
        [userIds],
      );
      const found = new Set(existingUsers.rows.map((row) => row.id.toLowerCase()));
      if (userIds.some((id) => !found.has(id))) {
        throw new UserNotFoundError();
      }
    }

    const createdByAdminId = await resolveCreatedByAdminId(client, actor);

    await client.query('DELETE FROM application_assignments WHERE client_id = $1', [
      normalizedClientDbId,
    ]);
    for (const item of normalized) {
      await client.query(
        `INSERT INTO application_assignments
           (id, client_id, subject_type, subject_id, created_by_admin_id)
         VALUES ($1, $2, $3, $4, $5)`,
        [randomUUID(), normalizedClientDbId, item.subjectType, item.subjectId, createdByAdminId],
      );
    }

    await writeAudit(client, {
      eventType: 'client.assignments_updated',
      result: 'success',
      actor,
      targetType: 'client',
      targetId: clientRow.id,
      clientId: clientRow.client_id,
      metadata: {
        count: normalized.length,
        clientId: clientRow.client_id,
        clientDbId: clientRow.id,
        clientName: clientRow.name,
      },
    });
  });
}

export async function listClientAssignments(
  pool: Db,
  clientDbId: string,
): Promise<ClientAssignment[]> {
  if (!isUuid(clientDbId)) {
    return [];
  }
  const result = await pool.query<{
    subject_type: AssignmentSubjectType;
    subject_id: string;
  }>(
    `SELECT subject_type, subject_id
       FROM application_assignments
      WHERE client_id = $1::uuid
      ORDER BY subject_type ASC, subject_id ASC`,
    [clientDbId.toLowerCase()],
  );
  return result.rows.map((row) => ({
    subjectType: row.subject_type,
    subjectId: row.subject_id,
  }));
}

export async function canUserAccessClient(
  db: Db,
  userId: string,
  clientDbId: string,
): Promise<boolean> {
  if (!isUuid(userId) || !isUuid(clientDbId)) {
    return false;
  }
  const normalizedUserId = userId.toLowerCase();
  const normalizedClientDbId = clientDbId.toLowerCase();
  const result = await db.query<{ allowed: boolean }>(
    `SELECT EXISTS (
       SELECT 1
         FROM clients c
         JOIN users u ON u.id = $2::uuid
         JOIN application_assignments a ON a.client_id = c.id
         LEFT JOIN group_members gm
           ON gm.group_id::text = a.subject_id AND gm.user_id = u.id
        WHERE c.id = $1::uuid
          AND c.status = 'active'
          AND u.deleted_at IS NULL
          AND u.status = 'active'
          AND (
            a.subject_type = 'all'
            OR (a.subject_type = 'user' AND a.subject_id = $2::text)
            OR (a.subject_type = 'group' AND gm.user_id IS NOT NULL)
          )
     ) AS allowed`,
    [normalizedClientDbId, normalizedUserId],
  );
  return result.rows[0]?.allowed === true;
}
