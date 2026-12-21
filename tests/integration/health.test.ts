import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { buildApp } from '../../src/app.js';
import { loadConfig } from '../../src/config.js';
import { checkDatabaseReady } from '../../src/db/pool.js';
import { deriveKey } from '../../src/modules/keys/keyring.js';
import { ensureInitialSigningKey } from '../../src/modules/keys/service.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { validEnv } from '../helpers/env.js';

const openApps: FastifyInstance[] = [];

const makeApp = async (options: Parameters<typeof buildApp>[0]) => {
  const app = await buildApp(options);
  openApps.push(app);
  return app;
};

afterEach(async () => {
  await Promise.all(openApps.splice(0).map((app) => app.close()));
});

describe('health endpoints', () => {
  it('GET /health/live returns 200 with status ok', async () => {
    const app = await makeApp({ config: loadConfig(validEnv()) });
    const res = await app.inject({ method: 'GET', url: '/health/live' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ status: 'ok' });
  });

  it('does not register /health/ready when no readiness check is provided', async () => {
    const app = await makeApp({ config: loadConfig(validEnv()) });
    const res = await app.inject({ method: 'GET', url: '/health/ready' });
    expect(res.statusCode).toBe(404);
  });

  it('GET /health/ready returns 200 when readiness resolves', async () => {
    const app = await makeApp({
      config: loadConfig(validEnv()),
      readiness: async () => {
        await Promise.resolve();
      },
    });
    const res = await app.inject({ method: 'GET', url: '/health/ready' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ status: 'ok' });
  });

  it('GET /health/ready returns 503 when readiness throws', async () => {
    const app = await makeApp({
      config: loadConfig(validEnv()),
      readiness: async () => {
        throw new Error('db down');
      },
    });
    const res = await app.inject({ method: 'GET', url: '/health/ready' });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ status: 'unavailable' });
    expect(res.body).not.toContain('db down');
  });

  it('generates or forwards x-request-id and echoes it on the response', async () => {
    const app = await makeApp({ config: loadConfig(validEnv()) });

    const generated = await app.inject({ method: 'GET', url: '/health/live' });
    expect(generated.headers['x-request-id']).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );

    const forwarded = await app.inject({
      method: 'GET',
      url: '/health/live',
      headers: { 'x-request-id': 'req-123' },
    });
    expect(forwarded.headers['x-request-id']).toBe('req-123');
  });
});

describe('database readiness', () => {
  let pool: Pool;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    const config = loadConfig(validEnv());
    await ensureInitialSigningKey(pool, deriveKey(config.appMasterKey, 'encryption'));
  });

  afterAll(async () => {
    await pool.end();
  });

  it('GET /health/ready returns 200 after migrations with an active signing key', async () => {
    const app = await makeApp({ config: loadConfig(validEnv()), pool });
    const res = await app.inject({ method: 'GET', url: '/health/ready' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ status: 'ok' });
  });

  it('GET /health/ready returns 503 when no active signing key exists', async () => {
    await pool.query("DELETE FROM signing_keys WHERE status = 'active'");
    const app = await makeApp({ config: loadConfig(validEnv()), pool });
    const res = await app.inject({ method: 'GET', url: '/health/ready' });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ status: 'unavailable' });
    expect(res.body).not.toMatch(/signing|sql|stack|error/i);
  });

  it('GET /health/ready returns 503 when the database query fails', async () => {
    const failingPool = {
      query: async () => {
        throw new Error('connection refused');
      },
    } as unknown as Pool;
    const app = await makeApp({ config: loadConfig(validEnv()), pool: failingPool });
    const res = await app.inject({ method: 'GET', url: '/health/ready' });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ status: 'unavailable' });
    expect(res.body).not.toContain('connection refused');
  });

  it('checkDatabaseReady rejects when schema_migrations has no rows', async () => {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        'CREATE TEMP TABLE schema_migrations (version text PRIMARY KEY) ON COMMIT DROP',
      );
      await expect(checkDatabaseReady(client)).rejects.toThrow(/migrations/);
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
  });
});
