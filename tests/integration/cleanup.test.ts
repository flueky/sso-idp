import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { activateAdminWithToken, bootstrapFirstAdmin } from '../../src/modules/admins/service.js';
import type { AuditActor } from '../../src/modules/audit/service.js';
import { listAudit } from '../../src/modules/audit/service.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { seedUser, waitFor } from '../helpers/oidc.js';

const NOW = new Date('2026-12-21T12:00:00.000Z');
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
const systemActor: AuditActor = { type: 'system', id: null };

function at(offsetMs: number): Date {
  return new Date(NOW.getTime() + offsetMs);
}

async function loadCleanup(): Promise<typeof import('../../src/jobs/cleanup.js')> {
  return import('../../src/jobs/cleanup.js');
}

describe('cleanup job', () => {
  let pool: Pool;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('deletes only expired rows, expires stale sessions, and returns cleanup counts', async () => {
    const { runCleanupOnce } = await loadCleanup();
    const user = await seedUser(pool, { email: 'cleanup-user@example.com' });
    const issued = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);
    const admin = await activateAdminWithToken(
      pool,
      issued.token,
      'Admin-Password-123456',
      systemActor,
    );

    const staleSessionId = randomUUID();
    await pool.query(
      `INSERT INTO user_sessions
         (id, user_id, provider_uid, created_at, last_seen_at, absolute_expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [staleSessionId, user.user.id, 'stale-uid', at(-2 * HOUR_MS), at(-31 * 60_000), at(HOUR_MS)],
    );
    await pool.query(
      `INSERT INTO user_sessions
         (id, user_id, provider_uid, created_at, last_seen_at, absolute_expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [randomUUID(), user.user.id, 'fresh-uid', at(-1000), NOW, at(HOUR_MS)],
    );

    for (const [uid, expiresAt] of [
      ['stale-model-1', at(-1000)],
      ['stale-model-2', at(-HOUR_MS)],
      ['fresh-model', at(HOUR_MS)],
    ] as const) {
      await pool.query(
        `INSERT INTO oidc_models (model, id_hash, uid, payload, expires_at)
         VALUES ('AuthorizationCode', $1, $2, '{}'::jsonb, $3)`,
        [randomUUID(), uid, expiresAt],
      );
    }
    await pool.query(
      `INSERT INTO oidc_models (model, id_hash, uid, payload, expires_at)
       VALUES ('Session', $1, 'no-expiry-model', '{}'::jsonb, NULL)`,
      [randomUUID()],
    );

    await pool.query(
      `INSERT INTO login_failures (identifier_hash, created_at) VALUES ('old-failure', $1)`,
      [at(-DAY_MS - 1000)],
    );
    await pool.query(
      `INSERT INTO login_failures (identifier_hash, created_at) VALUES ('recent-failure', $1)`,
      [at(-1000)],
    );

    await pool.query(
      `INSERT INTO admin_sessions
         (id, admin_id, token_hash, created_at, last_seen_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [randomUUID(), admin.id, 'stale-admin', at(-2 * HOUR_MS), at(-2 * HOUR_MS), at(-1000)],
    );
    await pool.query(
      `INSERT INTO admin_sessions
         (id, admin_id, token_hash, created_at, last_seen_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [randomUUID(), admin.id, 'fresh-admin', NOW, NOW, at(HOUR_MS)],
    );
    await pool.query(
      `INSERT INTO portal_sessions
         (id, user_id, token_hash, created_at, last_seen_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [randomUUID(), user.user.id, 'stale-portal', at(-2 * HOUR_MS), at(-2 * HOUR_MS), at(-1000)],
    );
    await pool.query(
      `INSERT INTO portal_sessions
         (id, user_id, token_hash, created_at, last_seen_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [randomUUID(), user.user.id, 'fresh-portal', NOW, NOW, at(HOUR_MS)],
    );

    const counts = await runCleanupOnce(pool, NOW);
    expect(counts).toEqual({
      expiredSessions: 1,
      deletedOidcModels: 2,
      deletedLoginFailures: 1,
    });

    const sessions = await pool.query<{ provider_uid: string; revoked_at: Date | null }>(
      'SELECT provider_uid, revoked_at FROM user_sessions',
    );
    expect(
      sessions.rows.find((row) => row.provider_uid === 'stale-uid')?.revoked_at,
    ).not.toBeNull();
    expect(sessions.rows.find((row) => row.provider_uid === 'fresh-uid')?.revoked_at).toBeNull();

    const models = await pool.query<{ uid: string }>('SELECT uid FROM oidc_models');
    expect(models.rows.map((row) => row.uid).sort()).toEqual([
      'fresh-model',
      'no-expiry-model',
    ]);

    const failures = await pool.query<{ identifier_hash: string }>(
      'SELECT identifier_hash FROM login_failures',
    );
    expect(failures.rows.map((row) => row.identifier_hash)).toEqual(['recent-failure']);

    const adminSessions = await pool.query<{ token_hash: string }>(
      'SELECT token_hash FROM admin_sessions',
    );
    expect(adminSessions.rows.map((row) => row.token_hash)).toEqual(['fresh-admin']);
    const portalSessions = await pool.query<{ token_hash: string }>(
      'SELECT token_hash FROM portal_sessions',
    );
    expect(portalSessions.rows.map((row) => row.token_hash)).toEqual(['fresh-portal']);

    const audit = await listAudit(pool, { eventType: 'session.expired' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.targetId).toBe(staleSessionId);
  });

  it('runs an immediate pass and stops further passes when stop is called', async () => {
    const { startCleanupJob } = await loadCleanup();
    const stale = new Date(Date.now() - DAY_MS - 60_000);
    await pool.query(
      `INSERT INTO login_failures (identifier_hash, created_at) VALUES ('job-first', $1)`,
      [stale],
    );

    const stop = startCleanupJob(pool, 20);
    await waitFor(async () => {
      const result = await pool.query(
        "SELECT 1 FROM login_failures WHERE identifier_hash = 'job-first'",
      );
      return result.rows.length === 0;
    });

    stop();
    await new Promise((resolve) => setTimeout(resolve, 30));
    await pool.query(
      `INSERT INTO login_failures (identifier_hash, created_at) VALUES ('job-second', $1)`,
      [stale],
    );
    await new Promise((resolve) => setTimeout(resolve, 120));

    const remaining = await pool.query(
      "SELECT 1 FROM login_failures WHERE identifier_hash = 'job-second'",
    );
    expect(remaining.rows).toHaveLength(1);
  });
});
