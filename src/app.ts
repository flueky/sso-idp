import { randomUUID } from 'node:crypto';
import Fastify, { type FastifyError, type FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import type { AppConfig } from './config.js';
import { checkDatabaseReady } from './db/pool.js';

export interface BuildAppOptions {
  config: AppConfig;
  pool?: Pool;
  readiness?: () => Promise<void>;
}

const REDACT_PATHS = [
  'password',
  'passwordHash',
  'client_secret',
  'clientSecret',
  'secret',
  'access_token',
  'id_token',
  'refresh_token',
  'authorization',
  'cookie',
  'code',
  'headers.authorization',
  'headers.cookie',
  'headers["set-cookie"]',
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["set-cookie"]',
  'res.headers["set-cookie"]',
];

export async function buildApp(options: BuildAppOptions): Promise<FastifyInstance> {
  const { config, pool, readiness } = options;
  const readinessCheck = readiness ?? (pool ? () => checkDatabaseReady(pool) : undefined);

  const app = Fastify({
    logger: {
      level: config.logLevel,
      redact: REDACT_PATHS,
    },
    trustProxy: config.trustedProxies.length > 0 ? config.trustedProxies : false,
    genReqId: (request) => {
      const header = request.headers['x-request-id'];
      if (typeof header === 'string' && header.trim().length > 0) {
        return header.trim();
      }
      return randomUUID();
    },
  });

  app.addHook('onRequest', async (request, reply) => {
    reply.header('x-request-id', request.id);
  });

  app.setErrorHandler((error: FastifyError, request, reply) => {
    const statusCode =
      typeof error.statusCode === 'number' && error.statusCode >= 400 && error.statusCode < 600
        ? error.statusCode
        : 500;
    if (statusCode >= 500) {
      request.log.error({ err: error }, 'request failed');
      return reply.code(statusCode).send({ error: 'internal_server_error' });
    }
    request.log.warn({ err: error }, 'request failed');
    return reply.code(statusCode).send({ error: error.code ?? 'bad_request' });
  });

  app.get('/health/live', async (_request, reply) => {
    reply.header('cache-control', 'no-store');
    return { status: 'ok' };
  });

  if (readinessCheck) {
    app.get('/health/ready', async (request, reply) => {
      reply.header('cache-control', 'no-store');
      try {
        await readinessCheck();
        return { status: 'ok' };
      } catch (error) {
        request.log.warn({ err: error }, 'readiness check failed');
        return reply.code(503).send({ status: 'unavailable' });
      }
    });
  }

  await app.ready();
  return app;
}
