import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import {
  UserNotFoundError,
  createUser,
  softDeleteUser,
} from '../../src/modules/accounts/users.js';
import { setClientAssignments, listClientAssignments } from '../../src/modules/access/service.js';
import { createClient } from '../../src/modules/clients/service.js';
import { deriveKey } from '../../src/modules/keys/keyring.js';
import {
  GroupConflictError,
  GroupMemberConflictError,
  GroupMemberNotFoundError,
  GroupNotFoundError,
  GroupValidationError,
  addGroupMember,
  createGroup,
  deleteGroup,
  getGroupWithMembers,
  listGroups,
  removeGroupMember,
  updateGroup,
} from '../../src/modules/groups/service.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const systemActor: AuditActor = { type: 'system', id: null };
const encryptionKey = deriveKey(Buffer.alloc(32, 7), 'encryption');

async function createTestUser(pool: Pool, email: string, displayName: string) {
  return createUser(pool, { email, displayName }, systemActor);
}

async function createTestClient(pool: Pool, name = 'Billing Portal') {
  const { client } = await createClient(
    pool,
    encryptionKey,
    {
      name,
      clientType: 'spa',
      redirectUris: ['https://billing.example.com/callback'],
      allowedScopes: ['openid', 'profile'],
    },
    systemActor,
  );
  return client;
}

describe('group service', () => {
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

  it('creates a group with trimmed fields and writes group.created audit', async () => {
    const group = await createGroup(
      pool,
      { name: '  Engineering  ', description: '  Core team  ' },
      systemActor,
    );

    expect(group.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(group.name).toBe('Engineering');
    expect(group.description).toBe('Core team');
    expect(group.createdAt).toBeInstanceOf(Date);
    expect(group.updatedAt).toBeInstanceOf(Date);

    const withoutDescription = await createGroup(pool, { name: 'Platform' }, systemActor);
    expect(withoutDescription.description).toBeNull();

    const audit = await listAudit(pool, { eventType: 'group.created', targetId: group.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.actorType).toBe('system');
    expect(audit.items[0]?.targetType).toBe('group');
    expect(audit.items[0]?.metadata).toMatchObject({
      groupId: group.id,
      groupName: 'Engineering',
    });
  });

  it('rejects empty names and duplicate group names', async () => {
    await expect(createGroup(pool, { name: '   ' }, systemActor)).rejects.toBeInstanceOf(
      GroupValidationError,
    );
    await expect(createGroup(pool, { name: 'Bad\u0007Name' }, systemActor)).rejects.toBeInstanceOf(
      GroupValidationError,
    );

    await createGroup(pool, { name: 'Operations' }, systemActor);
    await expect(createGroup(pool, { name: ' Operations ' }, systemActor)).rejects.toBeInstanceOf(
      GroupConflictError,
    );

    const count = await pool.query<{ count: number }>('SELECT count(*)::int AS count FROM groups');
    expect(count.rows[0]?.count).toBe(1);
  });

  it('updates group fields, audits changed fields, and handles conflicts and missing groups', async () => {
    const group = await createGroup(
      pool,
      { name: 'Operations', description: 'Initial' },
      systemActor,
    );

    const updated = await updateGroup(
      pool,
      group.id,
      { name: 'Platform', description: '  Renamed  ' },
      systemActor,
    );
    expect(updated.id).toBe(group.id);
    expect(updated.name).toBe('Platform');
    expect(updated.description).toBe('Renamed');
    expect(updated.createdAt.getTime()).toBe(group.createdAt.getTime());
    expect(updated.updatedAt).toBeInstanceOf(Date);

    const audit = await listAudit(pool, { eventType: 'group.updated', targetId: group.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.metadata).toMatchObject({
      groupId: group.id,
      groupName: 'Platform',
      changedFields: ['name', 'description'],
    });

    const cleared = await updateGroup(pool, group.id, { description: '   ' }, systemActor);
    expect(cleared.description).toBeNull();
    const clearedAudit = await listAudit(pool, { eventType: 'group.updated', targetId: group.id });
    expect(clearedAudit.items[0]?.metadata).toMatchObject({
      changedFields: ['description'],
    });
    expect(clearedAudit.items[1]?.metadata).toMatchObject({
      changedFields: ['name', 'description'],
    });

    await createGroup(pool, { name: 'Existing' }, systemActor);
    await expect(
      updateGroup(pool, group.id, { name: 'Existing' }, systemActor),
    ).rejects.toBeInstanceOf(GroupConflictError);

    await expect(updateGroup(pool, randomUUID(), { name: 'Missing' }, systemActor)).rejects.toBeInstanceOf(
      GroupNotFoundError,
    );
    await expect(updateGroup(pool, 'not-a-uuid', { name: 'Bad' }, systemActor)).rejects.toBeInstanceOf(
      GroupNotFoundError,
    );
  });

  it('lists groups and filters by query with LIKE escaping', async () => {
    await createGroup(pool, { name: 'Alpha' }, systemActor);
    await createGroup(pool, { name: 'Beta' }, systemActor);
    await createGroup(pool, { name: 'Gamma Team' }, systemActor);
    await createGroup(pool, { name: '100%_ops' }, systemActor);

    const all = await listGroups(pool);
    expect(all.map((group) => group.name)).toEqual(['100%_ops', 'Alpha', 'Beta', 'Gamma Team']);

    const team = await listGroups(pool, '  TEAM ');
    expect(team.map((group) => group.name)).toEqual(['Gamma Team']);

    const percent = await listGroups(pool, '%');
    expect(percent.map((group) => group.name)).toEqual(['100%_ops']);
  });

  it('adds and removes members with uniqueness and audit events', async () => {
    const group = await createGroup(pool, { name: 'Engineering' }, systemActor);
    const alice = await createTestUser(pool, 'alice@example.com', 'Alice');
    const bob = await createTestUser(pool, 'bob@example.com', 'Bob');

    await addGroupMember(pool, group.id, alice.id, systemActor);
    await expect(addGroupMember(pool, group.id, alice.id, systemActor)).rejects.toBeInstanceOf(
      GroupMemberConflictError,
    );
    await addGroupMember(pool, group.id, bob.id, systemActor);

    const withMembers = await getGroupWithMembers(pool, group.id);
    expect(withMembers.group.id).toBe(group.id);
    expect(withMembers.members.map((member) => member.id)).toEqual([alice.id, bob.id]);
    expect(withMembers.members[0]?.email).toBe('alice@example.com');
    expect(withMembers.members[0]?.displayName).toBe('Alice');

    const addedAudit = await listAudit(pool, { eventType: 'group.member_added', targetId: group.id });
    expect(addedAudit.items).toHaveLength(2);
    expect(addedAudit.items[0]?.metadata).toMatchObject({
      groupId: group.id,
      groupName: 'Engineering',
      userId: bob.id,
    });

    await removeGroupMember(pool, group.id, alice.id, systemActor);
    const afterRemove = await getGroupWithMembers(pool, group.id);
    expect(afterRemove.members.map((member) => member.id)).toEqual([bob.id]);

    const removedAudit = await listAudit(pool, {
      eventType: 'group.member_removed',
      targetId: group.id,
    });
    expect(removedAudit.items).toHaveLength(1);
    expect(removedAudit.items[0]?.metadata).toMatchObject({
      groupId: group.id,
      groupName: 'Engineering',
      userId: alice.id,
    });

    await expect(removeGroupMember(pool, group.id, alice.id, systemActor)).rejects.toBeInstanceOf(
      GroupMemberNotFoundError,
    );
    await expect(
      addGroupMember(pool, randomUUID(), alice.id, systemActor),
    ).rejects.toBeInstanceOf(GroupNotFoundError);
    await expect(addGroupMember(pool, group.id, randomUUID(), systemActor)).rejects.toBeInstanceOf(
      UserNotFoundError,
    );
  });

  it('excludes soft-deleted members and rejects adding deleted or missing users', async () => {
    const group = await createGroup(pool, { name: 'Engineering' }, systemActor);
    const active = await createTestUser(pool, 'active@example.com', 'Active');
    const deleted = await createTestUser(pool, 'deleted@example.com', 'Deleted');
    await addGroupMember(pool, group.id, active.id, systemActor);
    await addGroupMember(pool, group.id, deleted.id, systemActor);
    await softDeleteUser(pool, deleted.id, systemActor);

    const withMembers = await getGroupWithMembers(pool, group.id);
    expect(withMembers.members.map((member) => member.id)).toEqual([active.id]);

    await expect(addGroupMember(pool, group.id, deleted.id, systemActor)).rejects.toBeInstanceOf(
      UserNotFoundError,
    );
    await expect(
      getGroupWithMembers(pool, randomUUID()),
    ).rejects.toBeInstanceOf(GroupNotFoundError);
    await expect(getGroupWithMembers(pool, 'not-a-uuid')).rejects.toBeInstanceOf(GroupNotFoundError);
  });

  it('deletes a group, cascades members, removes group assignments, and audits deletion', async () => {
    const group = await createGroup(pool, { name: 'Engineering' }, systemActor);
    const other = await createGroup(pool, { name: 'Finance' }, systemActor);
    const alice = await createTestUser(pool, 'alice@example.com', 'Alice');
    const bob = await createTestUser(pool, 'bob@example.com', 'Bob');
    await addGroupMember(pool, group.id, alice.id, systemActor);
    const client = await createTestClient(pool);
    await setClientAssignments(
      pool,
      client.id,
      [
        { subjectType: 'group', groupId: group.id.toUpperCase() },
        { subjectType: 'group', groupId: other.id.toUpperCase() },
        { subjectType: 'user', userId: bob.id.toUpperCase() },
      ],
      systemActor,
    );

    await deleteGroup(pool, group.id.toUpperCase(), systemActor);

    await expect(getGroupWithMembers(pool, group.id)).rejects.toBeInstanceOf(GroupNotFoundError);
    const memberCount = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM group_members WHERE group_id = $1',
      [group.id],
    );
    expect(memberCount.rows[0]?.count).toBe(0);

    const assignments = await listClientAssignments(pool, client.id);
    expect(assignments).toEqual([
      { subjectType: 'group', subjectId: other.id },
      { subjectType: 'user', subjectId: bob.id },
    ]);
    const rawAssignments = await pool.query<{ subject_id: string }>(
      `SELECT subject_id FROM application_assignments
        WHERE client_id = $1 ORDER BY subject_type, subject_id`,
      [client.id],
    );
    expect(rawAssignments.rows.map((row) => row.subject_id)).toEqual([other.id, bob.id]);

    const audit = await listAudit(pool, { eventType: 'group.deleted', targetId: group.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.metadata).toMatchObject({
      groupId: group.id,
      groupName: 'Engineering',
    });

    await expect(deleteGroup(pool, group.id, systemActor)).rejects.toBeInstanceOf(GroupNotFoundError);
    await expect(deleteGroup(pool, 'not-a-uuid', systemActor)).rejects.toBeInstanceOf(
      GroupNotFoundError,
    );
  });
});
