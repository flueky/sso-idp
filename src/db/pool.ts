import { Pool, type PoolClient } from 'pg';

export type Db = Pool | PoolClient;

export function createPool(databaseUrl: string): Pool {
  return new Pool({
    connectionString: databaseUrl,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  });
}

export async function withTransaction<T>(
  pool: Pool,
  fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback failures so the original error is preserved.
    }
    throw error;
  } finally {
    client.release();
  }
}

export async function checkDatabaseReady(db: Db): Promise<void> {
  await db.query('SELECT 1');
  const result = await db.query('SELECT 1 FROM schema_migrations LIMIT 1');
  if ((result.rowCount ?? 0) === 0) {
    throw new Error('database migrations have not been applied');
  }
}
