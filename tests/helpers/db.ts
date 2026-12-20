import { Pool } from 'pg';
import { migrate } from '../../src/db/migrate.js';

export function getTestDatabaseUrl(): string {
  const url = process.env.TEST_DATABASE_URL;
  if (url === undefined || url.trim() === '') {
    throw new Error(
      'TEST_DATABASE_URL is not set. Start the test database with "docker compose -f compose.test.yaml up -d" and set TEST_DATABASE_URL=postgres://sso:sso@127.0.0.1:5433/sso_test',
    );
  }
  return url.trim();
}

export async function createTestPool(): Promise<Pool> {
  const pool = new Pool({ connectionString: getTestDatabaseUrl() });
  try {
    await migrate(pool);
  } catch (error) {
    await pool.end();
    throw error;
  }
  return pool;
}

export async function resetTestDatabase(pool: Pool): Promise<void> {
  await pool.query(
    `TRUNCATE users, admin_users, admin_sessions, portal_sessions, user_sessions, groups, group_members, clients, client_secrets, application_assignments, one_time_tokens, login_failures, oidc_models, signing_keys, system_settings, audit_events RESTART IDENTITY CASCADE`,
  );
}
