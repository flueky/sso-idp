import { existsSync } from 'node:fs';
import { buildApp } from './app.js';
import { loadConfig } from './config.js';
import { checkDatabaseReady, createPool } from './db/pool.js';
import { startCleanupJob } from './jobs/cleanup.js';
import { deriveKey } from './modules/keys/keyring.js';
import { activatePendingSigningKey, assertActiveSigningKey } from './modules/keys/service.js';
import { createOidcRuntime } from './modules/oidc/provider.js';

const SHUTDOWN_TIMEOUT_MS = 10_000;

async function main(): Promise<void> {
  if (existsSync('.env')) {
    process.loadEnvFile('.env');
  }

  const config = loadConfig(process.env);
  const pool = createPool(config.databaseUrl);

  let app: Awaited<ReturnType<typeof buildApp>>;
  let stopCleanup: (() => void) | undefined;
  try {
    await checkDatabaseReady(pool);
    await activatePendingSigningKey(pool);
    await assertActiveSigningKey(pool);

    const encryptionKey = deriveKey(config.appMasterKey, 'encryption');
    const cookieSigningKey = deriveKey(config.appMasterKey, 'cookie-signing');
    const runtime = await createOidcRuntime({
      config,
      pool,
      encryptionKey,
      cookieSigningKey,
    });
    app = await buildApp({
      config,
      pool,
      encryptionKey,
      cookieSigningKey,
      runtime,
    });
    stopCleanup = startCleanupJob(pool);
  } catch (error) {
    stopCleanup?.();
    await pool.end().catch(() => undefined);
    throw error;
  }

  if (config.allowInsecureHttp) {
    app.log.warn(
      { issuer: config.issuer },
      'ALLOW_INSECURE_HTTP is enabled: plain HTTP is allowed only for controlled test environments',
    );
  }

  let shuttingDown = false;
  const shutdown = async (signal: NodeJS.Signals): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'shutting down');
    const forceExit = setTimeout(() => {
      app.log.error('graceful shutdown timed out, forcing exit');
      process.exit(1);
    }, SHUTDOWN_TIMEOUT_MS);
    forceExit.unref();
    try {
      stopCleanup?.();
      await app.close();
      await pool.end();
      clearTimeout(forceExit);
      process.exit(0);
    } catch (error) {
      app.log.error({ err: error }, 'graceful shutdown failed');
      await pool.end().catch(() => undefined);
      clearTimeout(forceExit);
      process.exit(1);
    }
  };

  process.once('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.once('SIGTERM', () => {
    void shutdown('SIGTERM');
  });

  await app.listen({ host: config.host, port: config.port });
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'Unknown startup error';
  console.error(`Failed to start sso-idp: ${message}`);
  process.exitCode = 1;
});
