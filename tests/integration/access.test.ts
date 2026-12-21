import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import {
  UserNotFoundError,
  createUser,
  setUserStatus,
  softDeleteUser,
} from '../../src/modules/accounts/users.js';
import {
  AccessValidationError,
  canUserAccessClient,
  listClientAssignments,
  setClientAssignments,
  type AssignmentInput,
} from '../../src/modules/access/service.js';
import {
  ClientNotFoundError,
  createClient,
  setClientStatus,
} from '../../src/modules/clients/service.js';
import { GroupNotFoundError, addGroupMember, createGroup, removeGroupMember } from '../../src/modules/groups/service.js';
import { deriveKey } from '../../src/modules/keys/keyring.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const systemActor: AuditActor = { type: 'system', id: null };
const encryptionKey = deriveKey(Buffer.alloc(32, 7), 'encryption');

async function createActiveUser(pool: Pool, email: string, displayName = 'User') {
  const user = await createUser(pool, { email, displayName }, systemActor);
  return setUserStatus(pool, user.id, 'active', systemActor);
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

describe('application access assignments', () => {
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

  it('denies access when no assignments exist', async () => {
    const user = await createActiveUser(pool, 'alice@example.com', 'Alice');
    const client = await createTestClient(pool);

    await expect(canUserAccessClient(pool, user.id, client.id)).resolves.toBe(false);
    await expect(listClientAssignments(pool, client.id)).resolves.toEqual([]);
  });

  it('grants all-assigned clients to every active user and stores an empty subject id', async () => {
    const alice = await createActiveUser(pool, 'alice@example.com', 'Alice');
    const bob = await createActiveUser(pool, 'bob@example.com', 'Bob');
    const client = await createTestClient(pool);

    await setClientAssignments(pool, client.id, [{ subjectType: 'all' }], systemActor);

    await expect(canUserAccessClient(pool, alice.id, client.id)).resolves.toBe(true);
    await expect(canUserAccessClient(pool, bob.id, client.id)).resolves.toBe(true);
    await expect(listClientAssignments(pool, client.id)).resolves.toEqual([
      { subjectType: 'all', subjectId: '' },
    ]);

    const rows = await pool.query<{ subject_type: string; subject_id: string }>(
      'SELECT subject_type, subject_id FROM application_assignments WHERE client_id = $1',
      [client.id],
    );
    expect(rows.rows).toEqual([{ subject_type: 'all', subject_id: '' }]);

    const audit = await listAudit(pool, {
      eventType: 'client.assignments_updated',
      targetId: client.id,
    });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.targetType).toBe('client');
    expect(audit.items[0]?.clientId).toBe(client.clientId);
    expect(audit.items[0]?.actorType).toBe('system');
    expect(audit.items[0]?.metadata).toMatchObject({ count: 1 });
  });

  it('grants group assignments only to group members and revokes after member removal', async () => {
    const alice = await createActiveUser(pool, 'alice@example.com', 'Alice');
    const bob = await createActiveUser(pool, 'bob@example.com', 'Bob');
    const group = await createGroup(pool, { name: 'Engineering' }, systemActor);
    const client = await createTestClient(pool);
    await addGroupMember(pool, group.id, alice.id, systemActor);

    await setClientAssignments(
      pool,
      client.id,
      [{ subjectType: 'group', groupId: group.id }],
      systemActor,
    );

    await expect(canUserAccessClient(pool, alice.id, client.id)).resolves.toBe(true);
    await expect(canUserAccessClient(pool, bob.id, client.id)).resolves.toBe(false);
    await expect(listClientAssignments(pool, client.id)).resolves.toEqual([
      { subjectType: 'group', subjectId: group.id },
    ]);

    await removeGroupMember(pool, group.id, alice.id, systemActor);
    await expect(canUserAccessClient(pool, alice.id, client.id)).resolves.toBe(false);
  });

  it('grants direct user assignments only to the assigned user', async () => {
    const alice = await createActiveUser(pool, 'alice@example.com', 'Alice');
    const bob = await createActiveUser(pool, 'bob@example.com', 'Bob');
    const client = await createTestClient(pool);

    await setClientAssignments(
      pool,
      client.id,
      [{ subjectType: 'user', userId: alice.id }],
      systemActor,
    );

    await expect(canUserAccessClient(pool, alice.id, client.id)).resolves.toBe(true);
    await expect(canUserAccessClient(pool, bob.id, client.id)).resolves.toBe(false);
    await expect(listClientAssignments(pool, client.id)).resolves.toEqual([
      { subjectType: 'user', subjectId: alice.id },
    ]);
  });

  it('replaces previous assignments and deduplicates input', async () => {
    const alice = await createActiveUser(pool, 'alice@example.com', 'Alice');
    const bob = await createActiveUser(pool, 'bob@example.com', 'Bob');
    const group = await createGroup(pool, { name: 'Engineering' }, systemActor);
    const client = await createTestClient(pool);

    await setClientAssignments(pool, client.id, [{ subjectType: 'all' }], systemActor);
    await expect(canUserAccessClient(pool, alice.id, client.id)).resolves.toBe(true);

    await setClientAssignments(
      pool,
      client.id,
      [
        { subjectType: 'user', userId: bob.id },
        { subjectType: 'user', userId: bob.id },
        { subjectType: 'group', groupId: group.id },
        { subjectType: 'group', groupId: group.id },
      ],
      systemActor,
    );

    await expect(canUserAccessClient(pool, alice.id, client.id)).resolves.toBe(false);
    await expect(canUserAccessClient(pool, bob.id, client.id)).resolves.toBe(true);
    await expect(listClientAssignments(pool, client.id)).resolves.toEqual([
      { subjectType: 'group', subjectId: group.id },
      { subjectType: 'user', subjectId: bob.id },
    ]);
    const count = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM application_assignments WHERE client_id = $1',
      [client.id],
    );
    expect(count.rows[0]?.count).toBe(2);

    const audit = await listAudit(pool, {
      eventType: 'client.assignments_updated',
      targetId: client.id,
    });
    expect(audit.items).toHaveLength(2);
    expect(audit.items[0]?.metadata).toMatchObject({ count: 2 });
    expect(audit.items[1]?.metadata).toMatchObject({ count: 1 });

    await setClientAssignments(
      pool,
      client.id,
      [{ subjectType: 'all' }, { subjectType: 'all' }],
      systemActor,
    );
    await expect(listClientAssignments(pool, client.id)).resolves.toEqual([
      { subjectType: 'all', subjectId: '' },
    ]);
    await expect(canUserAccessClient(pool, alice.id, client.id)).resolves.toBe(true);
  });

  it('denies disabled, pending, and deleted users even with an all assignment', async () => {
    const active = await createActiveUser(pool, 'active@example.com', 'Active');
    const disabled = await createActiveUser(pool, 'disabled@example.com', 'Disabled');
    const deleted = await createActiveUser(pool, 'deleted@example.com', 'Deleted');
    const pending = await createUser(
      pool,
      { email: 'pending@example.com', displayName: 'Pending' },
      systemActor,
    );
    const locked = await createActiveUser(pool, 'locked@example.com', 'Locked');
    const client = await createTestClient(pool);
    await setClientAssignments(pool, client.id, [{ subjectType: 'all' }], systemActor);

    await setUserStatus(pool, disabled.id, 'disabled', systemActor);
    await softDeleteUser(pool, deleted.id, systemActor);
    await pool.query(`UPDATE users SET status = 'locked' WHERE id = $1`, [locked.id]);

    await expect(canUserAccessClient(pool, active.id, client.id)).resolves.toBe(true);
    await expect(canUserAccessClient(pool, disabled.id, client.id)).resolves.toBe(false);
    await expect(canUserAccessClient(pool, deleted.id, client.id)).resolves.toBe(false);
    await expect(canUserAccessClient(pool, pending.id, client.id)).resolves.toBe(false);
    await expect(canUserAccessClient(pool, locked.id, client.id)).resolves.toBe(false);
  });

  it('denies access when the client is disabled or user/client do not exist', async () => {
    const user = await createActiveUser(pool, 'alice@example.com', 'Alice');
    const client = await createTestClient(pool);
    const otherClient = await createTestClient(pool, 'Disabled App');
    await setClientAssignments(pool, client.id, [{ subjectType: 'all' }], systemActor);
    await setClientAssignments(pool, otherClient.id, [{ subjectType: 'all' }], systemActor);
    await setClientStatus(pool, otherClient.id, 'disabled', systemActor);

    await expect(canUserAccessClient(pool, user.id, client.id)).resolves.toBe(true);
    await expect(canUserAccessClient(pool, user.id, otherClient.id)).resolves.toBe(false);
    await expect(canUserAccessClient(pool, randomUUID(), client.id)).resolves.toBe(false);
    await expect(canUserAccessClient(pool, user.id, randomUUID())).resolves.toBe(false);
    await expect(canUserAccessClient(pool, 'not-a-uuid', client.id)).resolves.toBe(false);
    await expect(canUserAccessClient(pool, user.id, 'not-a-uuid')).resolves.toBe(false);
    await expect(listClientAssignments(pool, randomUUID())).resolves.toEqual([]);
    await expect(listClientAssignments(pool, 'not-a-uuid')).resolves.toEqual([]);
  });

  it('normalizes uppercase UUID inputs to canonical lowercase subject ids and keeps access consistent', async () => {
    const alice = await createActiveUser(pool, 'alice@example.com', 'Alice');
    const group = await createGroup(pool, { name: 'Engineering' }, systemActor);
    const client = await createTestClient(pool);
    await addGroupMember(pool, group.id.toUpperCase(), alice.id.toUpperCase(), systemActor);

    await setClientAssignments(
      pool,
      client.id.toUpperCase(),
      [
        { subjectType: 'group', groupId: group.id.toUpperCase() },
        { subjectType: 'user', userId: alice.id.toUpperCase() },
      ],
      systemActor,
    );

    const assignments = await listClientAssignments(pool, client.id.toUpperCase());
    expect(assignments).toEqual([
      { subjectType: 'group', subjectId: group.id },
      { subjectType: 'user', subjectId: alice.id },
    ]);
    const rows = await pool.query<{ subject_type: string; subject_id: string }>(
      `SELECT subject_type, subject_id FROM application_assignments
        WHERE client_id = $1 ORDER BY subject_type, subject_id`,
      [client.id],
    );
    expect(rows.rows).toEqual([
      { subject_type: 'group', subject_id: group.id },
      { subject_type: 'user', subject_id: alice.id },
    ]);
    expect(rows.rows.every((row) => row.subject_id === row.subject_id.toLowerCase())).toBe(true);

    await expect(
      canUserAccessClient(pool, alice.id.toUpperCase(), client.id.toUpperCase()),
    ).resolves.toBe(true);

    await expect(
      setClientAssignments(
        pool,
        client.id,
        [{ subjectType: 'group', groupId: 'ZZZZZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZZZZZZZZZ' }],
        systemActor,
      ),
    ).rejects.toBeInstanceOf(AccessValidationError);
    await expect(
      setClientAssignments(
        pool,
        client.id,
        [{ subjectType: 'user', userId: 'ABCDEFGH-1234-5678-90ab-cdef12345678' }],
        systemActor,
      ),
    ).rejects.toBeInstanceOf(AccessValidationError);
    await expect(listClientAssignments(pool, 'not-a-uuid')).resolves.toEqual([]);
  });

  it('serializes assignment validation with concurrent group deletion', async () => {
    const group = await createGroup(pool, { name: 'Engineering' }, systemActor);
    const client = await createTestClient(pool);
    const holder = await pool.connect();
    let settled = false;
    let pending: Promise<void>;
    try {
      await holder.query('BEGIN');
      await holder.query('SELECT id FROM groups WHERE id = $1 FOR UPDATE', [group.id]);

      pending = setClientAssignments(
        pool,
        client.id,
        [{ subjectType: 'group', groupId: group.id }],
        systemActor,
      );
      void pending.then(
        () => {
          settled = true;
        },
        () => {
          settled = true;
        },
      );
      await new Promise((resolve) => setTimeout(resolve, 200));
      expect(settled).toBe(false);

      await holder.query(
        `DELETE FROM application_assignments
          WHERE subject_type = 'group' AND subject_id = $1`,
        [group.id],
      );
      await holder.query('DELETE FROM groups WHERE id = $1', [group.id]);
      await holder.query('COMMIT');

      await expect(pending).rejects.toBeInstanceOf(GroupNotFoundError);
    } finally {
      await holder.query('ROLLBACK').catch(() => undefined);
      holder.release();
    }

    await expect(listClientAssignments(pool, client.id)).resolves.toEqual([]);
    const count = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM application_assignments WHERE client_id = $1',
      [client.id],
    );
    expect(count.rows[0]?.count).toBe(0);
  });

  it('validates client and subjects before replacing assignments and rolls back on failure', async () => {
    const alice = await createActiveUser(pool, 'alice@example.com', 'Alice');
    const deleted = await createActiveUser(pool, 'deleted@example.com', 'Deleted');
    await softDeleteUser(pool, deleted.id, systemActor);
    const client = await createTestClient(pool);
    await setClientAssignments(pool, client.id, [{ subjectType: 'all' }], systemActor);

    await expect(
      setClientAssignments(pool, randomUUID(), [{ subjectType: 'all' }], systemActor),
    ).rejects.toBeInstanceOf(ClientNotFoundError);
    await expect(
      setClientAssignments(pool, 'not-a-uuid', [{ subjectType: 'all' }], systemActor),
    ).rejects.toBeInstanceOf(ClientNotFoundError);
    await expect(
      setClientAssignments(
        pool,
        client.id,
        [{ subjectType: 'group', groupId: randomUUID() }],
        systemActor,
      ),
    ).rejects.toBeInstanceOf(GroupNotFoundError);
    await expect(
      setClientAssignments(
        pool,
        client.id,
        [{ subjectType: 'user', userId: randomUUID() }],
        systemActor,
      ),
    ).rejects.toBeInstanceOf(UserNotFoundError);
    await expect(
      setClientAssignments(
        pool,
        client.id,
        [{ subjectType: 'user', userId: deleted.id }],
        systemActor,
      ),
    ).rejects.toBeInstanceOf(UserNotFoundError);

    await expect(
      setClientAssignments(
        pool,
        client.id,
        [{ subjectType: 'user', userId: alice.id }, { subjectType: 'group', groupId: randomUUID() }],
        systemActor,
      ),
    ).rejects.toBeInstanceOf(GroupNotFoundError);

    await expect(
      setClientAssignments(
        pool,
        client.id,
        [{ subjectType: 'user', userId: 'not-a-uuid' }],
        systemActor,
      ),
    ).rejects.toBeInstanceOf(AccessValidationError);
    await expect(
      setClientAssignments(
        pool,
        client.id,
        [{ subjectType: 'team' } as unknown as AssignmentInput],
        systemActor,
      ),
    ).rejects.toBeInstanceOf(AccessValidationError);

    const assignments = await listClientAssignments(pool, client.id);
    expect(assignments).toEqual([{ subjectType: 'all', subjectId: '' }]);
  });
});
