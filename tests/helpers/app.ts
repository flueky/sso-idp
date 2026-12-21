import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { buildApp } from '../../src/app.js';
import { loadConfig, type AppConfig } from '../../src/config.js';
import { migrate } from '../../src/db/migrate.js';
import { deriveKey } from '../../src/modules/keys/keyring.js';
import { ensureInitialSigningKey } from '../../src/modules/keys/service.js';
import { createOidcRuntime, type OidcRuntime } from '../../src/modules/oidc/provider.js';
import { validEnv } from './env.js';

export interface TestAppContext {
  app: FastifyInstance;
  runtime: OidcRuntime;
  config: AppConfig;
  encryptionKey: Buffer;
  cookieSigningKey: Buffer;
}

type ConfigOverrides = Record<string, unknown>;

const APP_CONFIG_KEYS = new Set<string>([
  'nodeEnv',
  'host',
  'port',
  'issuer',
  'allowInsecureHttp',
  'trustedProxies',
  'databaseUrl',
  'appMasterKey',
  'logLevel',
  'backupDir',
]);

function splitOverrides(overrides: ConfigOverrides): {
  env: Record<string, string | undefined>;
  direct: Partial<AppConfig>;
} {
  const env: Record<string, string | undefined> = {};
  const direct: Partial<AppConfig> = {};
  for (const [key, value] of Object.entries(overrides)) {
    if (APP_CONFIG_KEYS.has(key)) {
      direct[key as keyof AppConfig] = value as never;
    } else if (typeof value === 'string' || value === undefined) {
      env[key] = value;
    } else if (typeof value === 'boolean' || typeof value === 'number') {
      env[key] = String(value);
    }
  }
  return { env, direct };
}

export async function createTestApp(
  pool: Pool,
  configOverrides: ConfigOverrides = {},
  options: { logStream?: { write(chunk: string): void } } = {},
): Promise<TestAppContext> {
  await migrate(pool);
  const { env, direct } = splitOverrides(configOverrides);
  const base = loadConfig(validEnv(env));
  const config: AppConfig = { ...base, ...direct };
  const encryptionKey = deriveKey(config.appMasterKey, 'encryption');
  const cookieSigningKey = deriveKey(config.appMasterKey, 'cookie-signing');

  await ensureInitialSigningKey(pool, encryptionKey);
  const runtime = await createOidcRuntime({
    config,
    pool,
    encryptionKey,
    cookieSigningKey,
  });
  const app = await buildApp({
    config,
    pool,
    encryptionKey,
    cookieSigningKey,
    runtime,
    ...(options.logStream !== undefined ? { logStream: options.logStream } : {}),
  });

  return { app, runtime, config, encryptionKey, cookieSigningKey };
}
