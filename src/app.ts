import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fastifyCookie from '@fastify/cookie';
import fastifyFormbody from '@fastify/formbody';
import fastifyHelmet from '@fastify/helmet';
import fastifyMiddie from '@fastify/middie';
import fastifyStatic from '@fastify/static';
import fastifyView from '@fastify/view';
import { Eta } from 'eta';
import Fastify, { type FastifyError, type FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { isSecureIssuer, type AppConfig } from './config.js';
import { checkDatabaseReady } from './db/pool.js';
import { registerAdminAdminRoutes } from './modules/admin/admins.js';
import { registerAdminAuditRoutes } from './modules/admin/audit.js';
import { registerAdminAuthRoutes } from './modules/admin/auth.js';
import { registerAdminClientRoutes } from './modules/admin/clients.js';
import { registerAdminGroupRoutes } from './modules/admin/groups.js';
import { registerAdminKeyRoutes } from './modules/admin/keys.js';
import { registerAdminSessionRoutes } from './modules/admin/sessions.js';
import { registerAdminSettingsRoutes } from './modules/admin/settings.js';
import { registerAdminGuard } from './modules/admin/session-guard.js';
import { registerAdminUserRoutes } from './modules/admin/users.js';
import { assertActiveSigningKey } from './modules/keys/service.js';
import { registerInteractionRoutes } from './modules/oidc/interactions.js';
import { waitForOidcPending, type OidcRuntime } from './modules/oidc/provider.js';
import { registerUserInfoRoute } from './modules/oidc/userinfo.js';
import { registerAccountRoutes } from './modules/web/account.js';

export interface BuildAppOptions {
  config: AppConfig;
  pool?: Pool;
  readiness?: () => Promise<void>;
  encryptionKey?: Buffer;
  cookieSigningKey?: Buffer;
  runtime?: OidcRuntime;
  /** Test seam: captures the app logger (including its redaction) without touching stdout. */
  logStream?: { write(chunk: string): void };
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

/** Client-supplied correlation ids are bounded so they cannot steer audit request_id values. */
const REQUEST_ID_PATTERN = /^[A-Za-z0-9._:-]{1,64}$/;

function resolveRequestId(header: string | string[] | undefined): string {
  if (typeof header === 'string') {
    const trimmed = header.trim();
    if (REQUEST_ID_PATTERN.test(trimmed)) {
      return trimmed;
    }
  }
  return randomUUID();
}

const OIDC_OWNED_PATHS = new Set([
  '/.well-known/openid-configuration',
  '/.well-known/oauth-authorization-server',
  '/.well-known/jwks.json',
  '/oauth2/authorize',
  '/oauth2/token',
]);

function isOidcOwnedPath(url: string): boolean {
  let pathname: string;
  try {
    pathname = new URL(url, 'http://localhost').pathname.toLowerCase();
  } catch {
    pathname = url.split('?')[0]!.toLowerCase();
  }
  if (OIDC_OWNED_PATHS.has(pathname)) {
    return true;
  }
  return pathname.startsWith('/oauth2/authorize/');
}

function createOidcDispatchMiddleware(runtime: OidcRuntime, issuer: string) {
  const callback = runtime.provider.callback();
  const issuerUrl = new URL(issuer);
  const issuerHost = issuerUrl.host;
  const issuerProtocol = issuerUrl.protocol.replace(/:$/, '');
  return (
    request: IncomingMessage,
    response: ServerResponse,
    next: (err?: unknown) => void,
  ): void => {
    if (!isOidcOwnedPath(request.url ?? '/')) {
      next();
      return;
    }
    // Always derive public URLs from the configured issuer, never from the request Host header.
    request.headers.host = issuerHost;
    request.headers['x-forwarded-host'] = issuerHost;
    request.headers['x-forwarded-proto'] = issuerProtocol;
    void callback(request, response);
  };
}

function resolveAssetRoot(name: string): string {
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [path.join(moduleDir, name), path.resolve(process.cwd(), 'src', name)];
  return candidates.find((candidate) => existsSync(candidate)) ?? candidates[candidates.length - 1]!;
}

export async function buildApp(options: BuildAppOptions): Promise<FastifyInstance> {
  const { config, pool, readiness, runtime } = options;
  if (runtime !== undefined && pool === undefined) {
    throw new Error('pool is required when an OIDC runtime is provided');
  }
  if (runtime !== undefined && options.encryptionKey === undefined) {
    throw new Error('encryptionKey is required when an OIDC runtime is provided');
  }
  const readinessCheck =
    readiness ??
    (pool
      ? async () => {
          await checkDatabaseReady(pool);
          await assertActiveSigningKey(pool);
        }
      : undefined);

  const app = Fastify({
    logger: {
      level: config.logLevel,
      redact: REDACT_PATHS,
      ...(options.logStream !== undefined ? { stream: options.logStream } : {}),
    },
    trustProxy: config.trustedProxies.length > 0 ? config.trustedProxies : false,
    genReqId: (request) => resolveRequestId(request.headers['x-request-id']),
  });

  // OIDC failure events are emitted outside a request lifecycle; route them through the same
  // pino logger (and therefore the same redaction paths and level) as request logs.
  runtime?.setLogger(app.log);

  app.addHook('onRequest', async (request, reply) => {
    reply.header('x-request-id', request.id);
  });

  const secureIssuer = isSecureIssuer(config.issuer);
  await app.register(fastifyHelmet, {
    global: true,
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        'default-src': ["'self'"],
        'base-uri': ["'self'"],
        'form-action': ["'self'"],
        'frame-ancestors': ["'none'"],
        'object-src': ["'none'"],
        'script-src': ["'self'"],
        'style-src': ["'self'"],
        'img-src': ["'self'", 'data:'],
        'font-src': ["'self'", 'data:'],
      },
    },
    xFrameOptions: { action: 'deny' },
    referrerPolicy: { policy: 'no-referrer' },
    hsts: secureIssuer
      ? { maxAge: 31_536_000, includeSubDomains: true, preload: false }
      : false,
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

  if (runtime !== undefined && pool !== undefined) {
    await app.register(fastifyCookie);
    await app.register(fastifyFormbody);
    const templatesRoot = resolveAssetRoot('templates');
    const publicRoot = resolveAssetRoot('public');
    const eta = new Eta({ views: templatesRoot });
    await app.register(fastifyView, {
      engine: { eta },
      root: templatesRoot,
    });
    await app.register(fastifyStatic, {
      root: publicRoot,
      prefix: '/assets',
    });
    await app.register(fastifyMiddie);
    app.use(createOidcDispatchMiddleware(runtime, config.issuer));
    registerInteractionRoutes(app, { config, pool, runtime });
    registerUserInfoRoute(app, { config, pool });
    registerAccountRoutes(app, { config, pool });
    registerAdminGuard(app, { config, pool });
    registerAdminAuthRoutes(app, { config, pool });
    registerAdminUserRoutes(app, { config, pool });
    registerAdminGroupRoutes(app, { config, pool });
    registerAdminClientRoutes(app, {
      config,
      pool,
      encryptionKey: options.encryptionKey!,
      runtime,
    });
    registerAdminSessionRoutes(app, { config, pool });
    registerAdminSettingsRoutes(app, { config, pool, runtime });
    registerAdminKeyRoutes(app, { config, pool, encryptionKey: options.encryptionKey! });
    registerAdminAdminRoutes(app, { config, pool });
    registerAdminAuditRoutes(app, { config, pool });
    app.addHook('onClose', async () => {
      await waitForOidcPending(runtime);
    });
  }

  await app.ready();
  return app;
}
