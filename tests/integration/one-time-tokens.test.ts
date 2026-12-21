import { createHash, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { withTransaction } from '../../src/db/pool.js';
import {
  InvalidOneTimeTokenError,
  consumeOneTimeToken,
  issueOneTimeToken,
} from '../../src/modules/accounts/one-time-tokens.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

describe('one-time tokens', () => {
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

  it('issues a 43-char base64url token and stores only its SHA-256 hash', async () => {
    const subjectId = randomUUID();
    const before = Date.now();
    const { token, expiresAt } = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId,
      purpose: 'user_activation',
      ttlSeconds: 86400,
    });

    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(expiresAt).toBeInstanceOf(Date);
    expect(expiresAt.getTime()).toBeGreaterThan(before + 86_000 * 1000);
    expect(expiresAt.getTime()).toBeLessThanOrEqual(before + 86_400 * 1000 + 5000);

    const result = await pool.query<{
      subject_type: string;
      subject_id: string;
      purpose: string;
      token_hash: string;
      consumed_at: Date | null;
      created_by_admin_id: string | null;
    }>('SELECT * FROM one_time_tokens');
    expect(result.rows).toHaveLength(1);
    const row = result.rows[0]!;
    expect(row.token_hash).toBe(sha256Hex(token));
    expect(row.token_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(row.token_hash).not.toBe(token);
    expect(JSON.stringify(row)).not.toContain(token);
    expect(row.subject_type).toBe('user');
    expect(row.subject_id).toBe(subjectId);
    expect(row.purpose).toBe('user_activation');
    expect(row.consumed_at).toBeNull();
    expect(row.created_by_admin_id).toBeNull();
  });

  it('stores created_by_admin_id when provided', async () => {
    const adminId = randomUUID();
    await pool.query(
      `INSERT INTO admin_users (id, email, email_normalized, status)
       VALUES ($1, $2, $3, 'active')`,
      [adminId, 'admin@example.com', 'admin@example.com'],
    );
    const subjectId = randomUUID();
    const { token } = await issueOneTimeToken(pool, {
      subjectType: 'admin',
      subjectId,
      purpose: 'admin_activation',
      ttlSeconds: 3600,
      createdByAdminId: adminId,
    });

    const result = await pool.query<{ created_by_admin_id: string | null }>(
      'SELECT created_by_admin_id FROM one_time_tokens WHERE token_hash = $1',
      [sha256Hex(token)],
    );
    expect(result.rows[0]?.created_by_admin_id).toBe(adminId);
  });

  it('consumes a token exactly once and returns its subject', async () => {
    const subjectId = randomUUID();
    const { token } = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId,
      purpose: 'user_password_reset',
      ttlSeconds: 3600,
    });

    await expect(consumeOneTimeToken(pool, token, 'user_password_reset')).resolves.toEqual({
      subjectType: 'user',
      subjectId,
    });
    await expect(consumeOneTimeToken(pool, token, 'user_password_reset')).rejects.toBeInstanceOf(
      InvalidOneTimeTokenError,
    );

    const result = await pool.query<{ consumed_at: Date | null }>(
      'SELECT consumed_at FROM one_time_tokens WHERE token_hash = $1',
      [sha256Hex(token)],
    );
    expect(result.rows[0]?.consumed_at).not.toBeNull();
  });

  it('rejects unknown tokens and wrong purposes without consuming the token', async () => {
    await expect(consumeOneTimeToken(pool, 'unknown-token', 'user_activation')).rejects.toBeInstanceOf(
      InvalidOneTimeTokenError,
    );

    const subjectId = randomUUID();
    const { token } = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId,
      purpose: 'user_activation',
      ttlSeconds: 86400,
    });

    await expect(consumeOneTimeToken(pool, token, 'user_password_reset')).rejects.toBeInstanceOf(
      InvalidOneTimeTokenError,
    );
    const unchanged = await pool.query<{ consumed_at: Date | null }>(
      'SELECT consumed_at FROM one_time_tokens WHERE token_hash = $1',
      [sha256Hex(token)],
    );
    expect(unchanged.rows[0]?.consumed_at).toBeNull();

    await expect(consumeOneTimeToken(pool, token, 'user_activation')).resolves.toEqual({
      subjectType: 'user',
      subjectId,
    });
  });

  it('rejects expired tokens', async () => {
    const subjectId = randomUUID();
    const { token } = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId,
      purpose: 'user_activation',
      ttlSeconds: 86400,
    });
    await pool.query(
      `UPDATE one_time_tokens SET expires_at = now() - interval '1 second' WHERE token_hash = $1`,
      [sha256Hex(token)],
    );

    await expect(consumeOneTimeToken(pool, token, 'user_activation')).rejects.toBeInstanceOf(
      InvalidOneTimeTokenError,
    );
  });

  it('invalidates the previous unused token when reissued for the same subject and purpose', async () => {
    const subjectId = randomUUID();
    const first = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId,
      purpose: 'user_activation',
      ttlSeconds: 86400,
    });
    const second = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId,
      purpose: 'user_activation',
      ttlSeconds: 86400,
    });
    expect(second.token).not.toBe(first.token);

    await expect(consumeOneTimeToken(pool, first.token, 'user_activation')).rejects.toBeInstanceOf(
      InvalidOneTimeTokenError,
    );
    const oldRow = await pool.query<{ consumed_at: Date | null }>(
      'SELECT consumed_at FROM one_time_tokens WHERE token_hash = $1',
      [sha256Hex(first.token)],
    );
    expect(oldRow.rows[0]?.consumed_at).not.toBeNull();

    await expect(consumeOneTimeToken(pool, second.token, 'user_activation')).resolves.toEqual({
      subjectType: 'user',
      subjectId,
    });
  });

  it('keeps tokens for different purposes or subjects valid', async () => {
    const subjectId = randomUUID();
    const otherSubjectId = randomUUID();
    const activation = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId,
      purpose: 'user_activation',
      ttlSeconds: 86400,
    });
    const reset = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId,
      purpose: 'user_password_reset',
      ttlSeconds: 3600,
    });
    const other = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId: otherSubjectId,
      purpose: 'user_activation',
      ttlSeconds: 86400,
    });

    await expect(consumeOneTimeToken(pool, activation.token, 'user_activation')).resolves.toEqual({
      subjectType: 'user',
      subjectId,
    });
    await expect(consumeOneTimeToken(pool, reset.token, 'user_password_reset')).resolves.toEqual({
      subjectType: 'user',
      subjectId,
    });
    await expect(consumeOneTimeToken(pool, other.token, 'user_activation')).resolves.toEqual({
      subjectType: 'user',
      subjectId: otherSubjectId,
    });
  });

  it('allows only one of two concurrent consumers to succeed', async () => {
    const subjectId = randomUUID();
    const { token } = await issueOneTimeToken(pool, {
      subjectType: 'user',
      subjectId,
      purpose: 'user_activation',
      ttlSeconds: 86400,
    });

    const results = await Promise.allSettled([
      consumeOneTimeToken(pool, token, 'user_activation'),
      consumeOneTimeToken(pool, token, 'user_activation'),
    ]);
    const fulfilled = results.filter((result) => result.status === 'fulfilled');
    const rejected = results.filter(
      (result) => result.status === 'rejected' && result.reason instanceof InvalidOneTimeTokenError,
    );
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
  });

  it('works inside a caller-provided transaction client', async () => {
    const subjectId = randomUUID();
    const issued = await withTransaction(pool, (client) =>
      issueOneTimeToken(client, {
        subjectType: 'admin',
        subjectId,
        purpose: 'admin_password_reset',
        ttlSeconds: 3600,
      }),
    );
    const consumed = await withTransaction(pool, (client) =>
      consumeOneTimeToken(client, issued.token, 'admin_password_reset'),
    );
    expect(consumed).toEqual({ subjectType: 'admin', subjectId });
  });
});
