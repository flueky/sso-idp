import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { migrate } from '../../src/db/migrate.js';
import { DEFAULT_SETTINGS, getSettings } from '../../src/modules/settings/service.js';
import { createTestPool, getTestDatabaseUrl, resetTestDatabase } from '../helpers/db.js';

const DESIGN_TABLES = [
  'users',
  'one_time_tokens',
  'login_failures',
  'admin_users',
  'user_sessions',
  'admin_sessions',
  'portal_sessions',
  'groups',
  'group_members',
  'clients',
  'client_secrets',
  'application_assignments',
  'oidc_models',
  'signing_keys',
  'system_settings',
  'audit_events',
];

const ORGANIZATION_TABLES = [
  'users',
  'admin_users',
  'groups',
  'clients',
  'application_assignments',
  'client_secrets',
  'user_sessions',
  'portal_sessions',
  'admin_sessions',
  'audit_events',
];

describe('database migrations', () => {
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

  it('can be run repeatedly without error', async () => {
    await expect(migrate(pool)).resolves.toBeUndefined();
    await expect(migrate(pool)).resolves.toBeUndefined();

    const result = await pool.query<{ version: string }>(
      'SELECT version FROM schema_migrations ORDER BY version',
    );
    expect(result.rows.map((row) => row.version)).toContain('0001_init.sql');
  });

  it('creates every table from design §8', async () => {
    const result = await pool.query<{ table_name: string }>(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'`,
    );
    const tables = result.rows.map((row) => row.table_name);
    for (const table of [...DESIGN_TABLES, 'schema_migrations']) {
      expect(tables, `missing table ${table}`).toContain(table);
    }
  });

  it('adds organization_id with default default to the main tables', async () => {
    const result = await pool.query<{
      table_name: string;
      column_default: string | null;
      is_nullable: string;
    }>(
      `SELECT table_name, column_default, is_nullable
       FROM information_schema.columns
       WHERE table_schema = 'public' AND column_name = 'organization_id'`,
    );
    const columns = new Map(result.rows.map((row) => [row.table_name, row]));
    for (const table of ORGANIZATION_TABLES) {
      const column = columns.get(table);
      expect(column, `missing organization_id on ${table}`).toBeDefined();
      expect(column?.is_nullable).toBe('NO');
      expect(column?.column_default).toBe("'default'::text");
    }
  });

  it('creates login_failures with the required columns', async () => {
    const result = await pool.query<{
      column_name: string;
      data_type: string;
      is_nullable: string;
      column_default: string | null;
    }>(
      `SELECT column_name, data_type, is_nullable, column_default
       FROM information_schema.columns
       WHERE table_schema = 'public' AND table_name = 'login_failures'`,
    );
    const columns = new Map(result.rows.map((row) => [row.column_name, row]));
    expect(columns.get('id')?.data_type).toBe('bigint');
    expect(columns.get('id')?.column_default).toContain('nextval');
    expect(columns.get('identifier_hash')?.is_nullable).toBe('NO');
    expect(columns.get('ip')?.is_nullable).toBe('YES');
    expect(columns.get('created_at')?.is_nullable).toBe('NO');
    expect(columns.get('created_at')?.data_type).toBe('timestamp with time zone');
  });

  it('creates the partial unique indexes', async () => {
    const result = await pool.query<{ tablename: string; indexdef: string }>(
      `SELECT tablename, indexdef FROM pg_indexes WHERE schemaname = 'public'`,
    );
    const indexes = result.rows;
    const hasIndex = (table: string, pattern: RegExp) =>
      indexes.some((row) => row.tablename === table && pattern.test(row.indexdef));

    expect(hasIndex('users', /UNIQUE INDEX.*\(email_normalized\).*WHERE.*deleted_at IS NULL/i)).toBe(
      true,
    );
    expect(hasIndex('client_secrets', /UNIQUE INDEX.*\(client_id\).*WHERE.*status = 'active'/i)).toBe(
      true,
    );
    expect(hasIndex('signing_keys', /UNIQUE INDEX.*\(status\).*WHERE.*status = 'active'/i)).toBe(
      true,
    );
    expect(hasIndex('signing_keys', /UNIQUE INDEX.*\(status\).*WHERE.*status = 'next'/i)).toBe(true);
  });

  it('returns DEFAULT_SETTINGS from getSettings', async () => {
    expect(await getSettings(pool)).toEqual(DEFAULT_SETTINGS);
  });

  it('applies the initial migration and seeds default settings on a fresh schema', async () => {
    const schema = `migrate_fresh_${randomUUID().replace(/-/g, '')}`;
    await pool.query(`CREATE SCHEMA ${schema}`);
    const freshPool = new Pool({
      connectionString: getTestDatabaseUrl(),
      options: `-c search_path=${schema}`,
    });
    try {
      await migrate(freshPool);

      const tables = await freshPool.query<{ table_name: string }>(
        `SELECT table_name FROM information_schema.tables WHERE table_schema = $1`,
        [schema],
      );
      const tableNames = tables.rows.map((row) => row.table_name);
      for (const table of [...DESIGN_TABLES, 'schema_migrations']) {
        expect(tableNames, `missing table ${table} in fresh schema`).toContain(table);
      }

      const seeded = await freshPool.query<{ value: unknown }>(
        'SELECT value FROM system_settings WHERE id = 1',
      );
      expect(seeded.rows).toHaveLength(1);
      expect(seeded.rows[0]?.value).toEqual(DEFAULT_SETTINGS);
      expect(await getSettings(freshPool)).toEqual(DEFAULT_SETTINGS);
    } finally {
      await freshPool.end();
      await pool.query(`DROP SCHEMA ${schema} CASCADE`);
    }
  });
});
