import type { PoolClient } from 'pg';
import { withTransaction, type Db } from '../../db/pool.js';
import { writeAudit, type AuditActor, type AuditResult } from '../audit/service.js';
import { getSettings } from '../settings/service.js';
import { dummyVerifyPassword, verifyPassword } from './password.js';
import { countRecentFailures, identifierHash, recordLoginFailure } from './throttle.js';
import { findUserByEmail, getUserById, normalizeEmail, type User } from './users.js';

export type UserLoginFailureReason =
  | 'invalid_credentials'
  | 'locked'
  | 'disabled'
  | 'rate_limited';

export type UserLoginResult =
  | { ok: true; user: User }
  | { ok: false; reason: UserLoginFailureReason };

export interface AuthenticateUserInput {
  email: string;
  password: string;
  ip: string | null;
  userAgent?: string | null;
  requestId?: string | null;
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

async function checkPassword(user: User, password: string): Promise<boolean> {
  if (user.passwordHash !== null) {
    return verifyPassword(user.passwordHash, password);
  }
  await dummyVerifyPassword(password);
  return false;
}

interface LoginAuditParams {
  result: AuditResult;
  reason: string;
  userId: string | null;
  input: AuthenticateUserInput;
}

async function writeLoginAudit(db: Db, params: LoginAuditParams): Promise<void> {
  const { input } = params;
  const actor: AuditActor =
    params.result === 'success' && params.userId !== null
      ? {
          type: 'user',
          id: params.userId,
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
    eventType: 'user.login',
    result: params.result,
    actor,
    targetType: params.userId !== null ? 'user' : null,
    targetId: params.userId,
    metadata: { reason: params.reason },
  });
}

/**
 * Authenticates an end user by email and password. Applies IP rate limiting and per-account
 * lockout, records login failures, writes a user.login audit event for every outcome, and never
 * creates any session (callers establish sessions separately).
 */
export async function authenticateUser(
  db: Db,
  input: AuthenticateUserInput,
): Promise<UserLoginResult> {
  const settings = await getSettings(db);
  const now = new Date();
  const { normalized, hashed } = normalizeLoginIdentifier(input.email);

  const failures = await countRecentFailures(db, {
    ip: input.ip,
    identifierHash: hashed,
    windowMinutes: settings.ipFailureWindowMinutes,
    now,
  });
  if (failures.byIp >= settings.ipFailureLimit) {
    await writeLoginAudit(db, {
      result: 'denied',
      reason: 'rate_limited',
      userId: null,
      input,
    });
    return { ok: false, reason: 'rate_limited' };
  }

  const user = normalized !== null ? await findUserByEmail(db, normalized) : null;
  if (!user) {
    await dummyVerifyPassword(input.password);
    await runInTransaction(db, async (client) => {
      await recordLoginFailure(client, { ip: input.ip, identifierHash: hashed, now });
      await writeLoginAudit(client, {
        result: 'failure',
        reason: 'invalid_credentials',
        userId: null,
        input,
      });
    });
    return { ok: false, reason: 'invalid_credentials' };
  }

  if (
    user.deletedAt !== null ||
    user.status === 'disabled' ||
    user.status === 'pending_activation'
  ) {
    // Burn an equivalent password hash check so disabled accounts are not distinguishable by timing.
    await checkPassword(user, input.password);
    await writeLoginAudit(db, {
      result: 'denied',
      reason: 'disabled',
      userId: user.id,
      input,
    });
    return { ok: false, reason: 'disabled' };
  }

  if (user.lockedUntil !== null && user.lockedUntil.getTime() > now.getTime()) {
    // Burn an equivalent password hash check so locked accounts are not distinguishable by timing.
    await checkPassword(user, input.password);
    await writeLoginAudit(db, {
      result: 'denied',
      reason: 'locked',
      userId: user.id,
      input,
    });
    return { ok: false, reason: 'locked' };
  }

  const passwordMatches = await checkPassword(user, input.password);

  if (passwordMatches) {
    return runInTransaction(db, async (client): Promise<UserLoginResult> => {
      const current = await client.query<{
        status: string;
        locked_until: Date | string | null;
        deleted_at: Date | string | null;
      }>(
        `SELECT status, locked_until, deleted_at
           FROM users
          WHERE id = $1
          FOR UPDATE`,
        [user.id],
      );
      const row = current.rows[0];
      if (
        !row ||
        row.deleted_at !== null ||
        row.status === 'disabled' ||
        row.status === 'pending_activation'
      ) {
        await writeLoginAudit(client, {
          result: 'denied',
          reason: 'disabled',
          userId: user.id,
          input,
        });
        return { ok: false, reason: 'disabled' };
      }
      if (row.locked_until !== null && new Date(row.locked_until).getTime() > now.getTime()) {
        await writeLoginAudit(client, {
          result: 'denied',
          reason: 'locked',
          userId: user.id,
          input,
        });
        return { ok: false, reason: 'locked' };
      }

      await client.query(
        `UPDATE users
            SET status = CASE WHEN status = 'locked' THEN 'active' ELSE status END,
                failed_login_count = 0,
                locked_until = NULL,
                last_login_at = $2,
                updated_at = now()
          WHERE id = $1`,
        [user.id, now],
      );
      const updatedUser = await getUserById(client, user.id);
      if (!updatedUser) {
        await writeLoginAudit(client, {
          result: 'denied',
          reason: 'disabled',
          userId: user.id,
          input,
        });
        return { ok: false, reason: 'disabled' };
      }
      await writeLoginAudit(client, {
        result: 'success',
        reason: 'success',
        userId: user.id,
        input,
      });
      return { ok: true, user: updatedUser };
    });
  }

  return runInTransaction(db, async (client): Promise<UserLoginResult> => {
    const current = await client.query<{
      failed_login_count: number;
      status: string;
      locked_until: Date | string | null;
      deleted_at: Date | string | null;
    }>(
      `SELECT failed_login_count, status, locked_until, deleted_at
         FROM users
        WHERE id = $1
        FOR UPDATE`,
      [user.id],
    );
    const row = current.rows[0];
    if (
      !row ||
      row.deleted_at !== null ||
      row.status === 'disabled' ||
      row.status === 'pending_activation'
    ) {
      await recordLoginFailure(client, { ip: input.ip, identifierHash: hashed, now });
      await writeLoginAudit(client, {
        result: 'denied',
        reason: 'disabled',
        userId: user.id,
        input,
      });
      return { ok: false, reason: 'disabled' };
    }

    const lockedUntilMs =
      row.locked_until === null ? null : new Date(row.locked_until).getTime();
    if (lockedUntilMs !== null && lockedUntilMs > now.getTime()) {
      // The account was locked concurrently after our initial state check; do not extend the lock.
      await writeLoginAudit(client, {
        result: 'denied',
        reason: 'locked',
        userId: user.id,
        input,
      });
      return { ok: false, reason: 'locked' };
    }

    const nextCount = Number(row.failed_login_count) + 1;
    let nextStatus = row.status;
    let nextLockedUntil: Date | string | null = row.locked_until;
    if (nextCount >= settings.maxFailedAttempts) {
      nextStatus = 'locked';
      nextLockedUntil = new Date(now.getTime() + settings.lockoutMinutes * 60_000);
    }

    await client.query(
      `UPDATE users
          SET failed_login_count = $2,
              status = $3,
              locked_until = $4,
              updated_at = now()
        WHERE id = $1`,
      [user.id, nextCount, nextStatus, nextLockedUntil],
    );
    await recordLoginFailure(client, { ip: input.ip, identifierHash: hashed, now });
    await writeLoginAudit(client, {
      result: 'failure',
      reason: 'invalid_credentials',
      userId: user.id,
      input,
    });
    return { ok: false, reason: 'invalid_credentials' };
  });
}
