import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { withTransaction, type Db } from '../../db/pool.js';

export type OneTimePurpose =
  | 'user_activation'
  | 'user_password_reset'
  | 'admin_activation'
  | 'admin_password_reset';

export type OneTimeSubjectType = 'user' | 'admin';

export interface IssueOneTimeTokenInput {
  subjectType: OneTimeSubjectType;
  subjectId: string;
  purpose: OneTimePurpose;
  ttlSeconds: number;
  createdByAdminId?: string | null;
}

export interface IssuedOneTimeToken {
  token: string;
  expiresAt: Date;
}

export interface ConsumedOneTimeToken {
  subjectType: OneTimeSubjectType;
  subjectId: string;
}

export class InvalidOneTimeTokenError extends Error {
  constructor(message = 'one-time token is invalid, expired, or already used') {
    super(message);
    this.name = 'InvalidOneTimeTokenError';
  }
}

export function hashOneTimeToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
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

/**
 * Issues a new 32-byte random token, persists only its SHA-256 digest, and invalidates any
 * still-unused token for the same (subjectType, subjectId, purpose).
 */
export async function issueOneTimeToken(
  db: Db,
  input: IssueOneTimeTokenInput,
): Promise<IssuedOneTimeToken> {
  const { subjectType, subjectId, purpose, ttlSeconds, createdByAdminId } = input;
  if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
    throw new RangeError('ttlSeconds must be a positive number');
  }

  const token = randomBytes(32).toString('base64url');
  const tokenHash = hashOneTimeToken(token);

  return runInTransaction(db, async (client) => {
    await client.query(
      `UPDATE one_time_tokens
          SET consumed_at = now()
        WHERE subject_type = $1
          AND subject_id = $2
          AND purpose = $3
          AND consumed_at IS NULL`,
      [subjectType, subjectId, purpose],
    );

    const inserted = await client.query<{ expires_at: Date }>(
      `INSERT INTO one_time_tokens
         (id, subject_type, subject_id, purpose, token_hash, expires_at, created_by_admin_id)
       VALUES ($1, $2, $3, $4, $5, now() + ($6::double precision * interval '1 second'), $7)
       RETURNING expires_at`,
      [randomUUID(), subjectType, subjectId, purpose, tokenHash, ttlSeconds, createdByAdminId ?? null],
    );
    const row = inserted.rows[0];
    if (!row) {
      throw new Error('failed to issue one-time token');
    }
    return { token, expiresAt: row.expires_at };
  });
}

/**
 * Atomically consumes a token matching the expected purpose. Throws InvalidOneTimeTokenError
 * when the token is unknown, expired, already consumed, or issued for a different purpose.
 */
export async function consumeOneTimeToken(
  db: Db,
  rawToken: string,
  expectedPurpose: OneTimePurpose,
): Promise<ConsumedOneTimeToken> {
  const tokenHash = hashOneTimeToken(rawToken);
  const result = await db.query<{ subject_type: OneTimeSubjectType; subject_id: string }>(
    `UPDATE one_time_tokens
        SET consumed_at = now()
      WHERE token_hash = $1
        AND purpose = $2
        AND consumed_at IS NULL
        AND expires_at > now()
      RETURNING subject_type, subject_id`,
    [tokenHash, expectedPurpose],
  );
  const row = result.rows[0];
  if (!row) {
    throw new InvalidOneTimeTokenError();
  }
  return { subjectType: row.subject_type, subjectId: row.subject_id };
}
