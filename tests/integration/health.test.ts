import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import { buildApp } from '../../src/app.js';
import { loadConfig } from '../../src/config.js';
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
