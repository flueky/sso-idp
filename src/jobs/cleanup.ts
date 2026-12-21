import type { Pool } from 'pg';
import { withTransaction } from '../db/pool.js';
import { expireInactiveUserSessions } from '../modules/sessions/user-sessions.js';
import { getSettings } from '../modules/settings/service.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const DEFAULT_INTERVAL_MS = 60_000;

export interface CleanupCounts {
  expiredSessions: number;
  deletedOidcModels: number;
  deletedLoginFailures: number;
}

/**
 * Performs one bounded cleanup pass. Session expiry is delegated to the ledger so its audit
 * events and oidc_model cleanup stay consistent; the remaining deletions are parameterized and
 * use only the supplied `now` for time boundaries.
 */
export async function runCleanupOnce(pool: Pool, now: Date = new Date()): Promise<CleanupCounts> {
  const expiredSessions = await expireInactiveUserSessions(pool, now);
  const settings = await getSettings(pool);
  const loginFailureCutoff = new Date(now.getTime() - DAY_MS);
  const adminIdleCutoff = new Date(now.getTime() - settings.adminSessionIdleSeconds * 1000);
  const portalIdleCutoff = new Date(now.getTime() - settings.portalSessionIdleSeconds * 1000);

  return withTransaction(pool, async (client) => {
    const models = await client.query(
      `DELETE FROM oidc_models
        WHERE expires_at IS NOT NULL AND expires_at <= $1`,
      [now],
    );
    const failures = await client.query('DELETE FROM login_failures WHERE created_at < $1', [
      loginFailureCutoff,
    ]);
    await client.query(
      `DELETE FROM admin_sessions
        WHERE expires_at <= $1 OR last_seen_at <= $2`,
      [now, adminIdleCutoff],
    );
    await client.query(
      `DELETE FROM portal_sessions
        WHERE expires_at <= $1 OR last_seen_at <= $2`,
      [now, portalIdleCutoff],
    );

    return {
      expiredSessions,
      deletedOidcModels: models.rowCount ?? 0,
      deletedLoginFailures: failures.rowCount ?? 0,
    };
  });
}

/**
 * Runs cleanup immediately, then repeatedly without overlapping passes. Failures are logged
 * by error name only (never SQL, connection strings, or keys) so the process keeps running.
 * The returned function stops the timer and prevents a queued pass from starting.
 */
export function startCleanupJob(pool: Pool, intervalMs = DEFAULT_INTERVAL_MS): () => void {
  const interval = Number.isFinite(intervalMs) && intervalMs > 0 ? intervalMs : DEFAULT_INTERVAL_MS;
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const tick = async (): Promise<void> => {
    if (stopped) return;
    try {
      await runCleanupOnce(pool);
    } catch (error) {
      const reason = error instanceof Error ? error.name : 'UnknownError';
      console.error(`cleanup job iteration failed: ${reason}`);
    }
    if (stopped) return;
    timer = setTimeout(() => {
      void tick();
    }, interval);
    timer.unref?.();
  };

  void tick();
  return () => {
    stopped = true;
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
  };
}
