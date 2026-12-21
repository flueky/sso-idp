import { createHash, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import {
  EmailConflictError,
  InvalidCurrentPasswordError,
  InvalidEmailError,
  InvalidOneTimeTokenError,
  PasswordPolicyError,
  UserNotFoundError,
  UserStateError,
  activateUser,
  changeUserPassword,
  createUser,
  findUserByEmail,
  getUserById,
  issueUserActivationToken,
  issueUserPasswordResetToken,
  listUsers,
  resetUserPasswordByToken,
  setUserStatus,
  softDeleteUser,
  unlockUser,
  updateUserProfile,
} from '../../src/modules/accounts/users.js';
import { verifyPassword } from '../../src/modules/accounts/password.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const systemActor: AuditActor = { type: 'system', id: null };
const OLD_PASSWORD = 'Old-Password-123456';
const NEW_PASSWORD = 'New-Password-654321';

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

async function createPendingUser(
  pool: Pool,
  email = 'alice@example.com',
  displayName = 'Alice',
) {
  return createUser(pool, { email, displayName }, systemActor);
}

async function createActiveUser(
  pool: Pool,
  email = 'active@example.com',
  displayName = 'Active User',
  password = OLD_PASSWORD,
) {
  const user = await createPendingUser(pool, email, displayName);
  const { token } = await issueUserActivationToken(pool, user.id, systemActor);
  return activateUser(pool, token, password, systemActor);
}

describe('user directory and account lifecycle', () => {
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

  it('creates a pending user with normalized email, email_verified false, and user.created audit', async () => {
    const user = await createUser(
      pool,
      { email: '  Foo@EXAMPLE.com ', displayName: '  Alice  ' },
      systemActor,
    );

    expect(user.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(user.status).toBe('pending_activation');
    expect(user.email).toBe('foo@example.com');
    expect(user.emailNormalized).toBe('foo@example.com');
    expect(user.emailVerified).toBe(false);
    expect(user.displayName).toBe('Alice');
    expect(user.passwordHash).toBeNull();
    expect(user.passwordChangedAt).toBeNull();
    expect(user.failedLoginCount).toBe(0);
    expect(user.lockedUntil).toBeNull();
    expect(user.lastLoginAt).toBeNull();
    expect(user.deletedAt).toBeNull();

    const audit = await listAudit(pool, { eventType: 'user.created', targetId: user.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.actorType).toBe('system');
    expect(audit.items[0]?.metadata).toMatchObject({
      status: 'pending_activation',
      emailMasked: 'f***@example.com',
      displayName: 'Alice',
    });
  });

  it('rejects creating a duplicate email address', async () => {
    await createPendingUser(pool, 'alice@example.com');
    await expect(
      createUser(pool, { email: 'ALICE@example.com', displayName: 'Other' }, systemActor),
    ).rejects.toBeInstanceOf(EmailConflictError);

    const count = await pool.query<{ count: number }>('SELECT count(*)::int AS count FROM users');
    expect(count.rows[0]?.count).toBe(1);
  });

  it('allows reusing an email after soft delete while keeping the old id/sub and disabling it', async () => {
    const oldUser = await createPendingUser(pool, 'alice@example.com');
    await softDeleteUser(pool, oldUser.id, systemActor);

    await expect(getUserById(pool, oldUser.id)).resolves.toBeNull();
    const oldRow = await pool.query<{ id: string; status: string; deleted_at: Date | null }>(
      'SELECT id, status, deleted_at FROM users WHERE id = $1',
      [oldUser.id],
    );
    expect(oldRow.rows[0]?.id).toBe(oldUser.id);
    expect(oldRow.rows[0]?.status).toBe('disabled');
    expect(oldRow.rows[0]?.deleted_at).not.toBeNull();

    const newUser = await createUser(
      pool,
      { email: 'alice@example.com', displayName: 'Alice Again' },
      systemActor,
    );
    expect(newUser.id).not.toBe(oldUser.id);
    expect(newUser.status).toBe('pending_activation');

    const found = await findUserByEmail(pool, 'ALICE@example.com');
    expect(found?.id).toBe(newUser.id);

    const deletedAudit = await listAudit(pool, { eventType: 'user.deleted', targetId: oldUser.id });
    expect(deletedAudit.items).toHaveLength(1);
  });

  it('issues activation tokens storing only the SHA-256 hash and audits the issuance', async () => {
    const user = await createPendingUser(pool);
    const before = Date.now();
    const issued = await issueUserActivationToken(pool, user.id, systemActor);

    expect(issued.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const ttlMs = issued.expiresAt.getTime() - before;
    expect(ttlMs).toBeGreaterThan(23.5 * 3600 * 1000);
    expect(ttlMs).toBeLessThanOrEqual(24 * 3600 * 1000 + 5000);

    const rows = await pool.query<{
      subject_type: string;
      subject_id: string;
      purpose: string;
      token_hash: string;
      consumed_at: Date | null;
    }>('SELECT subject_type, subject_id, purpose, token_hash, consumed_at FROM one_time_tokens');
    expect(rows.rows).toHaveLength(1);
    const row = rows.rows[0]!;
    expect(row.subject_type).toBe('user');
    expect(row.subject_id).toBe(user.id);
    expect(row.purpose).toBe('user_activation');
    expect(row.consumed_at).toBeNull();
    expect(row.token_hash).toBe(sha256Hex(issued.token));
    expect(row.token_hash).not.toBe(issued.token);
    expect(row.token_hash).not.toContain(issued.token);
    expect(JSON.stringify(row)).not.toContain(issued.token);

    const audit = await listAudit(pool, { eventType: 'user.activation_issued', targetId: user.id });
    expect(audit.items).toHaveLength(1);
    expect(JSON.stringify(audit.items)).not.toContain(issued.token);

    await expect(issueUserActivationToken(pool, randomUUID(), systemActor)).rejects.toBeInstanceOf(
      UserNotFoundError,
    );
  });

  it('activates a pending user after validating the password policy before consuming the token', async () => {
    const user = await createPendingUser(pool);
    const { token } = await issueUserActivationToken(pool, user.id, systemActor);

    await expect(activateUser(pool, token, 'short', systemActor)).rejects.toBeInstanceOf(
      PasswordPolicyError,
    );
    const unconsumed = await pool.query<{ consumed_at: Date | null }>(
      'SELECT consumed_at FROM one_time_tokens WHERE token_hash = $1',
      [sha256Hex(token)],
    );
    expect(unconsumed.rows[0]?.consumed_at).toBeNull();
    const stillPending = await getUserById(pool, user.id);
    expect(stillPending?.status).toBe('pending_activation');
    expect(stillPending?.passwordHash).toBeNull();

    const activated = await activateUser(pool, token, NEW_PASSWORD, systemActor);
    expect(activated.id).toBe(user.id);
    expect(activated.status).toBe('active');
    expect(activated.emailVerified).toBe(false);
    expect(activated.passwordHash?.startsWith('$argon2id$')).toBe(true);
    expect(activated.passwordChangedAt).toBeInstanceOf(Date);
    await expect(verifyPassword(activated.passwordHash!, NEW_PASSWORD)).resolves.toBe(true);

    await expect(activateUser(pool, token, NEW_PASSWORD, systemActor)).rejects.toBeInstanceOf(
      InvalidOneTimeTokenError,
    );
    await expect(issueUserActivationToken(pool, user.id, systemActor)).rejects.toBeInstanceOf(
      UserStateError,
    );

    const audit = await listAudit(pool, { eventType: 'user.activated', targetId: user.id });
    expect(audit.items).toHaveLength(1);
    expect(JSON.stringify(audit.items)).not.toContain(NEW_PASSWORD);
  });

  it('issues 1h password reset tokens and resets the password, invalidating the old one', async () => {
    const user = await createActiveUser(pool);
    const before = Date.now();
    const issued = await issueUserPasswordResetToken(pool, user.id, systemActor);
    const ttlMs = issued.expiresAt.getTime() - before;
    expect(ttlMs).toBeGreaterThan(0.9 * 3600 * 1000);
    expect(ttlMs).toBeLessThanOrEqual(3600 * 1000 + 5000);

    const issuedAudit = await listAudit(pool, {
      eventType: 'user.password_reset_issued',
      targetId: user.id,
    });
    expect(issuedAudit.items).toHaveLength(1);

    await expect(
      resetUserPasswordByToken(pool, issued.token, 'short', systemActor),
    ).rejects.toBeInstanceOf(PasswordPolicyError);
    const unconsumed = await pool.query<{ consumed_at: Date | null }>(
      'SELECT consumed_at FROM one_time_tokens WHERE token_hash = $1',
      [sha256Hex(issued.token)],
    );
    expect(unconsumed.rows[0]?.consumed_at).toBeNull();

    const reset = await resetUserPasswordByToken(pool, issued.token, NEW_PASSWORD, systemActor);
    expect(reset.status).toBe('active');
    await expect(verifyPassword(reset.passwordHash!, OLD_PASSWORD)).resolves.toBe(false);
    await expect(verifyPassword(reset.passwordHash!, NEW_PASSWORD)).resolves.toBe(true);

    await expect(
      resetUserPasswordByToken(pool, issued.token, NEW_PASSWORD, systemActor),
    ).rejects.toBeInstanceOf(InvalidOneTimeTokenError);

    const audit = await listAudit(pool, { eventType: 'user.password_reset', targetId: user.id });
    expect(audit.items).toHaveLength(1);
    expect(JSON.stringify(audit.items)).not.toContain(NEW_PASSWORD);
  });

  it('keeps disabled users disabled on reset and returns locked users to active', async () => {
    const disabled = await createActiveUser(pool, 'disabled@example.com', 'Disabled User');
    await setUserStatus(pool, disabled.id, 'disabled', systemActor);
    const disabledToken = await issueUserPasswordResetToken(pool, disabled.id, systemActor);
    const resetDisabled = await resetUserPasswordByToken(
      pool,
      disabledToken.token,
      NEW_PASSWORD,
      systemActor,
    );
    expect(resetDisabled.status).toBe('disabled');
    await expect(verifyPassword(resetDisabled.passwordHash!, NEW_PASSWORD)).resolves.toBe(true);

    const locked = await createActiveUser(pool, 'locked@example.com', 'Locked User');
    await pool.query(
      `UPDATE users
          SET status = 'locked', failed_login_count = 5, locked_until = now() + interval '10 minutes'
        WHERE id = $1`,
      [locked.id],
    );
    const lockedToken = await issueUserPasswordResetToken(pool, locked.id, systemActor);
    const resetLocked = await resetUserPasswordByToken(
      pool,
      lockedToken.token,
      NEW_PASSWORD,
      systemActor,
    );
    expect(resetLocked.status).toBe('active');
    expect(resetLocked.failedLoginCount).toBe(0);
    expect(resetLocked.lockedUntil).toBeNull();
    await expect(verifyPassword(resetLocked.passwordHash!, NEW_PASSWORD)).resolves.toBe(true);
  });

  it('updates profile while keeping id/sub stable and reports email conflicts', async () => {
    const alice = await createPendingUser(pool, 'alice@example.com', 'Alice');
    await createPendingUser(pool, 'bob@example.com', 'Bob');

    const updated = await updateUserProfile(
      pool,
      alice.id,
      { email: '  ALICE.NEW@Example.com ', displayName: 'Alice New' },
      systemActor,
    );
    expect(updated.id).toBe(alice.id);
    expect(updated.email).toBe('alice.new@example.com');
    expect(updated.emailNormalized).toBe('alice.new@example.com');
    expect(updated.displayName).toBe('Alice New');

    await expect(
      updateUserProfile(pool, alice.id, { email: 'bob@example.com' }, systemActor),
    ).rejects.toBeInstanceOf(EmailConflictError);
    await expect(
      updateUserProfile(pool, alice.id, { email: 'not-an-email' }, systemActor),
    ).rejects.toBeInstanceOf(InvalidEmailError);
    const reloaded = await getUserById(pool, alice.id);
    expect(reloaded?.email).toBe('alice.new@example.com');

    const audit = await listAudit(pool, { eventType: 'user.updated', targetId: alice.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.metadata).toMatchObject({
      changedFields: ['email', 'displayName'],
    });

    await expect(
      updateUserProfile(pool, randomUUID(), { displayName: 'Nobody' }, systemActor),
    ).rejects.toBeInstanceOf(UserNotFoundError);
  });

  it('lists users with search, status filter, and pagination while excluding deleted users', async () => {
    await createPendingUser(pool, 'alice@example.com', 'Alice Zhang');
    const bob = await createPendingUser(pool, 'bob@example.com', 'Bob Li');
    await createPendingUser(pool, 'carol@example.com', 'Carol Zhang');
    const dave = await createPendingUser(pool, 'dave@example.com', 'Dave Zhang');
    await setUserStatus(pool, bob.id, 'disabled', systemActor);
    await softDeleteUser(pool, dave.id, systemActor);

    const all = await listUsers(pool, {});
    expect(all.total).toBe(3);
    expect(all.items).toHaveLength(3);
    expect(all.page).toBe(1);
    expect(all.pageSize).toBe(20);
    expect(all.items.map((user) => user.id)).not.toContain(dave.id);

    const search = await listUsers(pool, { q: 'ZHANG' });
    expect(search.total).toBe(2);
    expect(search.items.map((user) => user.email).sort()).toEqual([
      'alice@example.com',
      'carol@example.com',
    ]);

    const searchByEmail = await listUsers(pool, { q: 'BOB@' });
    expect(searchByEmail.items.map((user) => user.email)).toEqual(['bob@example.com']);

    const disabled = await listUsers(pool, { status: 'disabled' });
    expect(disabled.items.map((user) => user.email)).toEqual(['bob@example.com']);

    const page1 = await listUsers(pool, { page: 1, pageSize: 2 });
    expect(page1.total).toBe(3);
    expect(page1.items).toHaveLength(2);
    const page2 = await listUsers(pool, { page: 2, pageSize: 2 });
    expect(page2.total).toBe(3);
    expect(page2.items).toHaveLength(1);
    const combinedIds = [...page1.items, ...page2.items].map((user) => user.id);
    expect(new Set(combinedIds).size).toBe(3);

    const wildcard = await listUsers(pool, { q: '%' });
    expect(wildcard.total).toBe(0);
  });

  it('sets user status and unlocks locked users with audit events', async () => {
    const user = await createActiveUser(pool);

    const disabled = await setUserStatus(pool, user.id, 'disabled', systemActor);
    expect(disabled.status).toBe('disabled');
    const enabled = await setUserStatus(pool, user.id, 'active', systemActor);
    expect(enabled.status).toBe('active');

    await pool.query(
      `UPDATE users
          SET status = 'locked', failed_login_count = 5, locked_until = now() + interval '10 minutes'
        WHERE id = $1`,
      [user.id],
    );
    const unlocked = await unlockUser(pool, user.id, systemActor);
    expect(unlocked.status).toBe('active');
    expect(unlocked.failedLoginCount).toBe(0);
    expect(unlocked.lockedUntil).toBeNull();

    expect(
      (await listAudit(pool, { eventType: 'user.disabled', targetId: user.id })).items,
    ).toHaveLength(1);
    expect(
      (await listAudit(pool, { eventType: 'user.enabled', targetId: user.id })).items,
    ).toHaveLength(1);
    expect(
      (await listAudit(pool, { eventType: 'user.unlocked', targetId: user.id })).items,
    ).toHaveLength(1);

    await expect(setUserStatus(pool, randomUUID(), 'disabled', systemActor)).rejects.toBeInstanceOf(
      UserNotFoundError,
    );
    await expect(unlockUser(pool, randomUUID(), systemActor)).rejects.toBeInstanceOf(
      UserNotFoundError,
    );
  });

  it('changes password after verifying the current password and validating policy', async () => {
    const user = await createActiveUser(pool);
    const past = new Date(Date.now() - 3600 * 1000);
    await pool.query('UPDATE users SET password_changed_at = $2 WHERE id = $1', [user.id, past]);

    await expect(
      changeUserPassword(pool, user.id, 'wrong-current-password', NEW_PASSWORD, systemActor),
    ).rejects.toBeInstanceOf(InvalidCurrentPasswordError);
    await expect(
      changeUserPassword(pool, user.id, OLD_PASSWORD, 'short', systemActor),
    ).rejects.toBeInstanceOf(PasswordPolicyError);

    await changeUserPassword(pool, user.id, OLD_PASSWORD, NEW_PASSWORD, systemActor);
    const updated = await getUserById(pool, user.id);
    expect(updated?.passwordHash).not.toBeNull();
    await expect(verifyPassword(updated!.passwordHash!, OLD_PASSWORD)).resolves.toBe(false);
    await expect(verifyPassword(updated!.passwordHash!, NEW_PASSWORD)).resolves.toBe(true);
    expect(updated!.passwordChangedAt?.getTime()).toBeGreaterThan(past.getTime());

    const audit = await listAudit(pool, { eventType: 'user.password_changed', targetId: user.id });
    expect(audit.items).toHaveLength(1);
    expect(JSON.stringify(audit.items)).not.toContain(OLD_PASSWORD);
    expect(JSON.stringify(audit.items)).not.toContain(NEW_PASSWORD);

    await expect(
      changeUserPassword(pool, randomUUID(), OLD_PASSWORD, NEW_PASSWORD, systemActor),
    ).rejects.toBeInstanceOf(UserNotFoundError);
  });
});
