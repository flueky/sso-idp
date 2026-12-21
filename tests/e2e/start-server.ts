import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { setClientAssignments } from '../../src/modules/access/service.js';
import {
  activateUser,
  createUser,
  issueUserActivationToken,
} from '../../src/modules/accounts/users.js';
import { bootstrapFirstAdmin } from '../../src/modules/admins/service.js';
import type { AuditActor } from '../../src/modules/audit/service.js';
import { createClient } from '../../src/modules/clients/service.js';
import { createPool } from '../../src/db/pool.js';
import { deriveKey } from '../../src/modules/keys/keyring.js';
import { resetTestDatabase } from '../helpers/db.js';
import { startListeningTestApp } from '../helpers/listening-app.js';
import { STATE_PATH, type E2eState } from './support.js';

const systemActor: AuditActor = { type: 'system', id: null };
const ADMIN_EMAIL = 'admin-e2e@example.com';
const ADMIN_PASSWORD = 'Admin-E2E-Password-123';
const SEED_EMAIL = 'seed-e2e@example.com';
const SEED_PASSWORD = 'Seed-User-Password-123';

async function main(): Promise<void> {
  const baseUrl = process.env.E2E_BASE_URL?.trim();
  const databaseUrl = process.env.TEST_DATABASE_URL?.trim();
  if (!baseUrl || !databaseUrl) {
    throw new Error('E2E_BASE_URL and TEST_DATABASE_URL are required for the E2E harness');
  }
  const port = Number(new URL(baseUrl).port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`E2E_BASE_URL must include a valid port: ${baseUrl}`);
  }

  const pool = createPool(databaseUrl);
  try {
    await resetTestDatabase(pool);
    const encryptionKey = deriveKey(Buffer.alloc(32, 7), 'encryption');

    const { token: adminActivationToken } = await bootstrapFirstAdmin(pool, ADMIN_EMAIL);

    const createdUser = await createUser(
      pool,
      { email: SEED_EMAIL, displayName: 'E2E Seed User' },
      systemActor,
    );
    const { token: userActivationToken } = await issueUserActivationToken(
      pool,
      createdUser.id,
      systemActor,
    );
    const seedUser = await activateUser(pool, userActivationToken, SEED_PASSWORD, systemActor);

    const redirectUri = `${baseUrl}/callback`;
    const createdClient = await createClient(
      pool,
      encryptionKey,
      {
        name: 'E2E Seed Client',
        clientType: 'web',
        tokenEndpointAuthMethod: 'client_secret_basic',
        redirectUris: [redirectUri],
        allowedScopes: ['openid', 'profile', 'email'],
      },
      systemActor,
    );
    await setClientAssignments(
      pool,
      createdClient.client.id,
      [{ subjectType: 'all' }],
      systemActor,
    );

    const state: E2eState = {
      baseUrl,
      redirectUri,
      adminEmail: ADMIN_EMAIL,
      adminPassword: ADMIN_PASSWORD,
      adminActivationToken,
      seedUser: {
        email: seedUser.email,
        password: SEED_PASSWORD,
        userId: seedUser.id,
      },
      seedClient: {
        clientId: createdClient.client.clientId,
        clientSecret: createdClient.rawSecret ?? '',
        dbId: createdClient.client.id,
      },
    };
    mkdirSync(path.dirname(STATE_PATH), { recursive: true });
    writeFileSync(STATE_PATH, JSON.stringify(state, null, 2), 'utf8');

    const app = await startListeningTestApp(pool, {}, { port });
    console.log(`E2E harness ready at ${baseUrl}`);
    const shutdown = async (): Promise<void> => {
      await app.close();
      await pool.end().catch(() => undefined);
      process.exit(0);
    };
    process.once('SIGTERM', () => void shutdown());
    process.once('SIGINT', () => void shutdown());
  } catch (error) {
    await pool.end().catch(() => undefined);
    throw error;
  }
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
