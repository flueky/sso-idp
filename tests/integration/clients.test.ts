import { createHash, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import {
  ClientNotFoundError,
  ClientStateError,
  ClientValidationError,
  createClient,
  deleteClient,
  getClientByDbId,
  getClientByOauthClientId,
  listClients,
  loadProviderClient,
  rotateClientSecret,
  setClientStatus,
  updateClient,
} from '../../src/modules/clients/service.js';
import { decryptSecret, deriveKey } from '../../src/modules/keys/keyring.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const systemActor: AuditActor = { type: 'system', id: null };
const encryptionKey = deriveKey(Buffer.alloc(32, 7), 'encryption');

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function expectedFingerprint(secret: string): string {
  return sha256Hex(secret).slice(0, 16);
}

interface CreateWebOverrides {
  name?: string;
  description?: string;
  redirectUris?: string[];
  allowedScopes?: Array<'openid' | 'profile' | 'email'>;
  accessTokenTtlSeconds?: number;
  idTokenTtlSeconds?: number;
  tokenEndpointAuthMethod?: 'client_secret_basic' | 'client_secret_post';
}

async function createWebClient(pool: Pool, overrides: CreateWebOverrides = {}) {
  return createClient(
    pool,
    encryptionKey,
    {
      name: overrides.name ?? 'Billing Portal',
      description: overrides.description,
      clientType: 'web',
      redirectUris: overrides.redirectUris ?? ['https://billing.example.com/callback'],
      allowedScopes: overrides.allowedScopes ?? ['openid', 'profile', 'email'],
      tokenEndpointAuthMethod: overrides.tokenEndpointAuthMethod,
      accessTokenTtlSeconds: overrides.accessTokenTtlSeconds,
      idTokenTtlSeconds: overrides.idTokenTtlSeconds,
    },
    systemActor,
  );
}

describe('client registry service', () => {
  let pool: Pool;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
  });

  afterEach(async () => {
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('creates a web client with an encrypted secret and returns the raw secret once', async () => {
    const { client, rawSecret } = await createClient(
      pool,
      encryptionKey,
      {
        name: '  Billing Portal  ',
        description: '  Billing  ',
        clientType: 'web',
        redirectUris: [
          'https://billing.example.com/callback',
          'https://billing.example.com/callback',
          'https://billing.example.com/silent',
        ],
        allowedScopes: ['openid', 'profile', 'profile', 'email'],
        accessTokenTtlSeconds: 1200,
        idTokenTtlSeconds: 600,
      },
      systemActor,
    );

    expect(client.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(client.clientId).toMatch(/^app_[A-Za-z0-9_-]{22}$/);
    expect(client.name).toBe('Billing Portal');
    expect(client.description).toBe('Billing');
    expect(client.clientType).toBe('web');
    expect(client.tokenEndpointAuthMethod).toBe('client_secret_basic');
    expect(client.redirectUris).toEqual([
      'https://billing.example.com/callback',
      'https://billing.example.com/silent',
    ]);
    expect(client.allowedScopes).toEqual(['openid', 'profile', 'email']);
    expect(client.accessTokenTtlSeconds).toBe(1200);
    expect(client.idTokenTtlSeconds).toBe(600);
    expect(client.status).toBe('active');
    expect(client.createdAt).toBeInstanceOf(Date);
    expect(client.updatedAt).toBeInstanceOf(Date);

    expect(rawSecret).not.toBeNull();
    expect(rawSecret).toMatch(/^sec_[A-Za-z0-9_-]{43}$/);

    const secretRows = await pool.query<{
      id: string;
      client_id: string;
      secret_ciphertext: Buffer;
      fingerprint: string;
      status: string;
      revoked_at: Date | null;
    }>(
      `SELECT id, client_id, secret_ciphertext, fingerprint, status, revoked_at
         FROM client_secrets`,
    );
    expect(secretRows.rows).toHaveLength(1);
    const secretRow = secretRows.rows[0]!;
    expect(secretRow.client_id).toBe(client.id);
    expect(secretRow.status).toBe('active');
    expect(secretRow.revoked_at).toBeNull();
    expect(secretRow.fingerprint).toBe(expectedFingerprint(rawSecret!));
    expect(Buffer.isBuffer(secretRow.secret_ciphertext)).toBe(true);
    expect(secretRow.secret_ciphertext.indexOf(Buffer.from(rawSecret!, 'utf8'))).toBe(-1);
    expect(secretRow.secret_ciphertext.toString('latin1')).not.toContain(rawSecret!);
    expect(secretRow.fingerprint).not.toContain(rawSecret!);
    expect(JSON.stringify(secretRow)).not.toContain(rawSecret!);
    expect(decryptSecret(encryptionKey, secretRow.secret_ciphertext)).toBe(rawSecret);

    const columnRows = await pool.query<{ column_name: string; data_type: string }>(
      `SELECT column_name, data_type FROM information_schema.columns
        WHERE table_name = 'client_secrets' ORDER BY ordinal_position`,
    );
    const columns = columnRows.rows.map((row) => row.column_name);
    expect(columns).toEqual([
      'id',
      'organization_id',
      'client_id',
      'secret_ciphertext',
      'fingerprint',
      'status',
      'created_at',
      'revoked_at',
    ]);
    expect(columns.filter((column) => /secret/i.test(column))).toEqual(['secret_ciphertext']);

    const audit = await listAudit(pool, { eventType: 'client.created', targetId: client.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.actorType).toBe('system');
    expect(audit.items[0]?.targetType).toBe('client');
    expect(audit.items[0]?.clientId).toBe(client.clientId);
    expect(audit.items[0]?.metadata).toMatchObject({
      clientId: client.clientId,
      clientDbId: client.id,
      clientName: 'Billing Portal',
      clientType: 'web',
      status: 'active',
      fingerprint: expectedFingerprint(rawSecret!),
    });
    expect(JSON.stringify(audit.items)).not.toContain(rawSecret!);
  });

  it('loads provider metadata with the decrypted secret, scopes, and TTLs', async () => {
    const { client, rawSecret } = await createWebClient(pool, {
      name: 'Billing Portal',
      redirectUris: ['https://billing.example.com/callback'],
      allowedScopes: ['openid', 'profile', 'email'],
      tokenEndpointAuthMethod: 'client_secret_post',
      accessTokenTtlSeconds: 900,
      idTokenTtlSeconds: 300,
    });

    const loaded = await loadProviderClient(pool, encryptionKey, client.clientId);
    expect(loaded).toBeDefined();
    expect(loaded?.accessTokenTtlSeconds).toBe(900);
    expect(loaded?.idTokenTtlSeconds).toBe(300);
    expect(loaded?.metadata).toMatchObject({
      client_id: client.clientId,
      client_name: 'Billing Portal',
      application_type: 'web',
      token_endpoint_auth_method: 'client_secret_post',
      client_secret: rawSecret,
      redirect_uris: ['https://billing.example.com/callback'],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      scope: 'openid profile email',
      id_token_signed_response_alg: 'RS256',
      require_auth_time: true,
    });

    const defaults = await createWebClient(pool, { name: 'Default TTL Client' });
    const defaultLoad = await loadProviderClient(pool, encryptionKey, defaults.client.clientId);
    expect(defaultLoad?.accessTokenTtlSeconds).toBeNull();
    expect(defaultLoad?.idTokenTtlSeconds).toBeNull();
    expect(defaultLoad?.metadata.token_endpoint_auth_method).toBe('client_secret_basic');

    await expect(
      loadProviderClient(pool, encryptionKey, 'app_does_not_exist'),
    ).resolves.toBeUndefined();
  });

  it('creates spa and native public clients without secrets and with auth method none', async () => {
    const spa = await createClient(
      pool,
      encryptionKey,
      {
        name: 'Customer SPA',
        clientType: 'spa',
        redirectUris: ['https://spa.example.com/callback'],
        allowedScopes: ['openid', 'profile'],
      },
      systemActor,
    );
    expect(spa.rawSecret).toBeNull();
    expect(spa.client.tokenEndpointAuthMethod).toBe('none');
    expect(spa.client.clientType).toBe('spa');
    expect(spa.client.allowedScopes).toEqual(['openid', 'profile']);

    const spaLoad = await loadProviderClient(pool, encryptionKey, spa.client.clientId);
    expect(spaLoad?.metadata).toMatchObject({
      client_id: spa.client.clientId,
      client_name: 'Customer SPA',
      application_type: 'web',
      token_endpoint_auth_method: 'none',
      redirect_uris: ['https://spa.example.com/callback'],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      scope: 'openid profile',
      id_token_signed_response_alg: 'RS256',
      require_auth_time: true,
    });
    expect(spaLoad?.metadata).not.toHaveProperty('client_secret');

    const native = await createClient(
      pool,
      encryptionKey,
      {
        name: 'Mobile App',
        clientType: 'native',
        tokenEndpointAuthMethod: 'none',
        redirectUris: ['https://mobile.example.com/callback'],
        allowedScopes: ['openid'],
      },
      systemActor,
    );
    expect(native.rawSecret).toBeNull();
    expect(native.client.tokenEndpointAuthMethod).toBe('none');
    const nativeLoad = await loadProviderClient(pool, encryptionKey, native.client.clientId);
    expect(nativeLoad?.metadata.application_type).toBe('native');
    expect(nativeLoad?.metadata).not.toHaveProperty('client_secret');

    const secretCount = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM client_secrets',
    );
    expect(secretCount.rows[0]?.count).toBe(0);

    await expect(
      createClient(
        pool,
        encryptionKey,
        {
          name: 'Bad Web',
          clientType: 'web',
          tokenEndpointAuthMethod: 'none',
          redirectUris: ['https://bad.example.com/callback'],
          allowedScopes: ['openid'],
        },
        systemActor,
      ),
    ).rejects.toBeInstanceOf(ClientValidationError);

    await expect(
      createClient(
        pool,
        encryptionKey,
        {
          name: 'Bad SPA',
          clientType: 'spa',
          tokenEndpointAuthMethod: 'client_secret_basic',
          redirectUris: ['https://bad.example.com/callback'],
          allowedScopes: ['openid'],
        },
        systemActor,
      ),
    ).rejects.toBeInstanceOf(ClientValidationError);

    await expect(
      createClient(
        pool,
        encryptionKey,
        {
          name: 'Bad Redirect',
          clientType: 'spa',
          redirectUris: ['/relative'],
          allowedScopes: ['openid'],
        },
        systemActor,
      ),
    ).rejects.toBeInstanceOf(ClientValidationError);
    await expect(
      createClient(
        pool,
        encryptionKey,
        {
          name: 'Bad Scopes',
          clientType: 'spa',
          redirectUris: ['https://ok.example.com/callback'],
          allowedScopes: ['profile'],
        },
        systemActor,
      ),
    ).rejects.toBeInstanceOf(ClientValidationError);

    const clients = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM clients',
    );
    expect(clients.rows[0]?.count).toBe(2);
  });

  it('updates client metadata, clears nullable fields, and audits changed fields', async () => {
    const { client, rawSecret } = await createWebClient(pool, {
      name: 'Original',
      description: 'Original description',
      redirectUris: ['https://old.example.com/callback'],
      allowedScopes: ['openid', 'profile', 'email'],
      accessTokenTtlSeconds: 1200,
      idTokenTtlSeconds: 600,
    });

    const updated = await updateClient(
      pool,
      client.id,
      {
        name: '  Renamed  ',
        description: null,
        redirectUris: [
          'https://new.example.com/callback',
          'https://new.example.com/callback',
          'https://new.example.com/second',
        ],
        allowedScopes: ['openid', 'email', 'email'],
        accessTokenTtlSeconds: 900,
        idTokenTtlSeconds: null,
      },
      systemActor,
    );
    expect(updated.id).toBe(client.id);
    expect(updated.clientId).toBe(client.clientId);
    expect(updated.name).toBe('Renamed');
    expect(updated.description).toBeNull();
    expect(updated.redirectUris).toEqual([
      'https://new.example.com/callback',
      'https://new.example.com/second',
    ]);
    expect(updated.allowedScopes).toEqual(['openid', 'email']);
    expect(updated.accessTokenTtlSeconds).toBe(900);
    expect(updated.idTokenTtlSeconds).toBeNull();
    expect(updated.updatedAt.getTime()).toBeGreaterThanOrEqual(client.updatedAt.getTime());

    const loaded = await loadProviderClient(pool, encryptionKey, client.clientId);
    expect(loaded?.metadata.redirect_uris).toEqual([
      'https://new.example.com/callback',
      'https://new.example.com/second',
    ]);
    expect(loaded?.metadata.scope).toBe('openid email');
    expect(loaded?.metadata.client_secret).toBe(rawSecret);
    expect(loaded?.accessTokenTtlSeconds).toBe(900);
    expect(loaded?.idTokenTtlSeconds).toBeNull();

    const narrowed = await updateClient(
      pool,
      client.id,
      { description: 'Back again', allowedScopes: ['openid'], accessTokenTtlSeconds: null },
      systemActor,
    );
    expect(narrowed.description).toBe('Back again');
    expect(narrowed.allowedScopes).toEqual(['openid']);
    expect(narrowed.accessTokenTtlSeconds).toBeNull();

    const audit = await listAudit(pool, { eventType: 'client.updated', targetId: client.id });
    expect(audit.items).toHaveLength(2);
    const firstAudit = audit.items.find((item) =>
      (item.metadata.changedFields as string[]).includes('redirectUris'),
    );
    expect(firstAudit?.metadata).toMatchObject({
      clientId: client.clientId,
      clientDbId: client.id,
      clientName: 'Renamed',
      changedFields: expect.arrayContaining([
        'name',
        'description',
        'redirectUris',
        'allowedScopes',
        'accessTokenTtlSeconds',
        'idTokenTtlSeconds',
      ]),
      scopes: ['openid', 'email'],
      redirectUris: ['https://new.example.com/callback', 'https://new.example.com/second'],
    });
    expect(JSON.stringify(audit.items)).not.toContain(rawSecret!);

    await expect(
      updateClient(pool, client.id, { allowedScopes: ['profile'] }, systemActor),
    ).rejects.toBeInstanceOf(ClientValidationError);
    await expect(
      updateClient(pool, client.id, { redirectUris: ['https://x.example.com/#frag'] }, systemActor),
    ).rejects.toBeInstanceOf(ClientValidationError);
    await expect(
      updateClient(pool, client.id, { name: '   ' }, systemActor),
    ).rejects.toBeInstanceOf(ClientValidationError);

    const unchanged = await getClientByDbId(pool, client.id);
    expect(unchanged?.allowedScopes).toEqual(['openid']);
    expect(unchanged?.redirectUris).toEqual([
      'https://new.example.com/callback',
      'https://new.example.com/second',
    ]);

    await expect(updateClient(pool, randomUUID(), { name: 'Nope' }, systemActor)).rejects.toBeInstanceOf(
      ClientNotFoundError,
    );
    await expect(updateClient(pool, 'not-a-uuid', { name: 'Nope' }, systemActor)).rejects.toBeInstanceOf(
      ClientNotFoundError,
    );
  });

  it('rotates the secret, revokes the previous row, and keeps only one active secret', async () => {
    const { client, rawSecret: oldSecret } = await createWebClient(pool);
    const beforeRows = await pool.query<{
      id: string;
      secret_ciphertext: Buffer;
      fingerprint: string;
    }>('SELECT id, secret_ciphertext, fingerprint FROM client_secrets');
    const oldRow = beforeRows.rows[0]!;

    const rotated = await rotateClientSecret(pool, encryptionKey, client.id, systemActor);
    expect(rotated.rawSecret).toMatch(/^sec_[A-Za-z0-9_-]{43}$/);
    expect(rotated.rawSecret).not.toBe(oldSecret);
    expect(rotated.fingerprint).toBe(expectedFingerprint(rotated.rawSecret));
    expect(rotated.fingerprint).not.toBe(oldRow.fingerprint);

    const rows = await pool.query<{
      id: string;
      client_id: string;
      secret_ciphertext: Buffer;
      fingerprint: string;
      status: string;
      revoked_at: Date | null;
    }>(
      `SELECT id, client_id, secret_ciphertext, fingerprint, status, revoked_at
         FROM client_secrets ORDER BY created_at ASC, id ASC`,
    );
    expect(rows.rows).toHaveLength(2);
    const oldAfter = rows.rows.find((row) => row.id === oldRow.id)!;
    expect(oldAfter.status).toBe('revoked');
    expect(oldAfter.revoked_at).not.toBeNull();
    expect(oldAfter.fingerprint).toBe(oldRow.fingerprint);
    expect(oldAfter.secret_ciphertext.equals(oldRow.secret_ciphertext)).toBe(true);

    const newRow = rows.rows.find((row) => row.id !== oldRow.id)!;
    expect(newRow.client_id).toBe(client.id);
    expect(newRow.status).toBe('active');
    expect(newRow.revoked_at).toBeNull();
    expect(newRow.fingerprint).toBe(rotated.fingerprint);
    expect(newRow.secret_ciphertext.indexOf(Buffer.from(rotated.rawSecret, 'utf8'))).toBe(-1);
    expect(decryptSecret(encryptionKey, newRow.secret_ciphertext)).toBe(rotated.rawSecret);
    expect(rows.rows.filter((row) => row.status === 'active')).toHaveLength(1);

    const loaded = await loadProviderClient(pool, encryptionKey, client.clientId);
    expect(loaded?.metadata.client_secret).toBe(rotated.rawSecret);
    expect(loaded?.metadata.client_secret).not.toBe(oldSecret);

    const audit = await listAudit(pool, {
      eventType: 'client.secret_rotated',
      targetId: client.id,
    });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.metadata).toMatchObject({
      clientId: client.clientId,
      clientDbId: client.id,
      clientName: client.name,
      fingerprint: rotated.fingerprint,
    });
    expect(JSON.stringify(audit.items)).not.toContain(oldSecret!);
    expect(JSON.stringify(audit.items)).not.toContain(rotated.rawSecret);

    const spa = await createClient(
      pool,
      encryptionKey,
      {
        name: 'Public SPA',
        clientType: 'spa',
        redirectUris: ['https://spa.example.com/callback'],
        allowedScopes: ['openid'],
      },
      systemActor,
    );
    await expect(rotateClientSecret(pool, encryptionKey, spa.client.id, systemActor)).rejects.toBeInstanceOf(
      ClientStateError,
    );
    await expect(rotateClientSecret(pool, encryptionKey, randomUUID(), systemActor)).rejects.toBeInstanceOf(
      ClientNotFoundError,
    );
    await expect(rotateClientSecret(pool, encryptionKey, 'bad-id', systemActor)).rejects.toBeInstanceOf(
      ClientNotFoundError,
    );
  });

  it('disables and re-enables a client and hides disabled clients from provider loading', async () => {
    const { client, rawSecret } = await createWebClient(pool);

    const disabled = await setClientStatus(pool, client.id, 'disabled', systemActor);
    expect(disabled.status).toBe('disabled');
    await expect(
      loadProviderClient(pool, encryptionKey, client.clientId),
    ).resolves.toBeUndefined();

    const enabled = await setClientStatus(pool, client.id, 'active', systemActor);
    expect(enabled.status).toBe('active');
    const loaded = await loadProviderClient(pool, encryptionKey, client.clientId);
    expect(loaded?.metadata.client_secret).toBe(rawSecret);

    const audit = await listAudit(pool, {
      eventType: 'client.status_changed',
      targetId: client.id,
    });
    expect(audit.items).toHaveLength(2);
    expect(audit.items.map((item) => item.metadata)).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ status: 'disabled', from: 'active', to: 'disabled' }),
        expect.objectContaining({ status: 'active', from: 'disabled', to: 'active' }),
      ]),
    );
    expect(JSON.stringify(audit.items)).not.toContain(rawSecret!);

    await expect(
      setClientStatus(pool, client.id, 'deleted' as 'active', systemActor),
    ).rejects.toBeInstanceOf(ClientValidationError);
    await expect(
      setClientStatus(pool, randomUUID(), 'disabled', systemActor),
    ).rejects.toBeInstanceOf(ClientNotFoundError);
  });

  it('deletes a client and cascades secrets and application assignments with audit', async () => {
    const { client, rawSecret } = await createWebClient(pool);
    await pool.query(
      `INSERT INTO application_assignments (id, client_id, subject_type, subject_id)
       VALUES ($1, $2, 'all', '')`,
      [randomUUID(), client.id],
    );
    await pool.query(
      `INSERT INTO application_assignments (id, client_id, subject_type, subject_id)
       VALUES ($1, $2, 'user', $3)`,
      [randomUUID(), client.id, randomUUID()],
    );

    await deleteClient(pool, client.id, systemActor);

    const clients = await pool.query('SELECT id FROM clients');
    const secrets = await pool.query('SELECT id FROM client_secrets');
    const assignments = await pool.query('SELECT id FROM application_assignments');
    expect(clients.rowCount).toBe(0);
    expect(secrets.rowCount).toBe(0);
    expect(assignments.rowCount).toBe(0);
    await expect(getClientByDbId(pool, client.id)).resolves.toBeNull();
    await expect(
      loadProviderClient(pool, encryptionKey, client.clientId),
    ).resolves.toBeUndefined();

    const audit = await listAudit(pool, { eventType: 'client.deleted', targetId: client.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]?.metadata).toMatchObject({
      clientId: client.clientId,
      clientDbId: client.id,
      clientName: client.name,
      status: 'active',
    });
    expect(JSON.stringify(audit.items)).not.toContain(rawSecret!);

    await expect(deleteClient(pool, client.id, systemActor)).rejects.toBeInstanceOf(
      ClientNotFoundError,
    );
    await expect(deleteClient(pool, 'bad-id', systemActor)).rejects.toBeInstanceOf(
      ClientNotFoundError,
    );
  });

  it('lists and looks up clients with search, status filter, and no secret exposure', async () => {
    const web = await createWebClient(pool, { name: 'Alpha Web' });
    const spa = await createClient(
      pool,
      encryptionKey,
      {
        name: 'Beta SPA',
        clientType: 'spa',
        redirectUris: ['https://beta.example.com/callback'],
        allowedScopes: ['openid'],
      },
      systemActor,
    );
    const native = await createClient(
      pool,
      encryptionKey,
      {
        name: 'Gamma Native 100%',
        clientType: 'native',
        redirectUris: ['https://gamma.example.com/callback'],
        allowedScopes: ['openid', 'email'],
      },
      systemActor,
    );
    await setClientStatus(pool, native.client.id, 'disabled', systemActor);

    const all = await listClients(pool);
    expect(all).toHaveLength(3);
    expect(all.map((client) => client.id).sort()).toEqual(
      [web.client.id, spa.client.id, native.client.id].sort(),
    );
    expect(JSON.stringify(all)).not.toContain(web.rawSecret!);

    const byName = await listClients(pool, { q: 'beta' });
    expect(byName.map((client) => client.id)).toEqual([spa.client.id]);
    const byClientId = await listClients(pool, { q: web.client.clientId.slice(0, 12) });
    expect(byClientId.map((client) => client.id)).toEqual([web.client.id]);
    const disabled = await listClients(pool, { status: 'disabled' });
    expect(disabled.map((client) => client.id)).toEqual([native.client.id]);
    const enabled = await listClients(pool, { status: 'active' });
    expect(enabled.map((client) => client.id).sort()).toEqual(
      [web.client.id, spa.client.id].sort(),
    );
    const literalPercent = await listClients(pool, { q: '%' });
    expect(literalPercent).toHaveLength(1);
    expect(literalPercent[0]?.id).toBe(native.client.id);

    const byDbId = await getClientByDbId(pool, web.client.id);
    expect(byDbId).toEqual(web.client);
    const byOauthId = await getClientByOauthClientId(pool, web.client.clientId);
    expect(byOauthId).toEqual(web.client);
    await expect(getClientByDbId(pool, 'not-a-uuid')).resolves.toBeNull();
    await expect(getClientByDbId(pool, randomUUID())).resolves.toBeNull();
    await expect(getClientByOauthClientId(pool, 'app_missing')).resolves.toBeNull();
  });

  it('never writes any client secret into audit metadata across lifecycle events', async () => {
    const { client, rawSecret } = await createWebClient(pool);
    const rotated = await rotateClientSecret(pool, encryptionKey, client.id, systemActor);
    await updateClient(pool, client.id, { name: 'Audited Client' }, systemActor);
    await setClientStatus(pool, client.id, 'disabled', systemActor);
    await deleteClient(pool, client.id, systemActor);

    const audit = await listAudit(pool, { limit: 200 });
    expect(audit.items.map((item) => item.eventType).sort()).toEqual(
      [
        'client.created',
        'client.deleted',
        'client.secret_rotated',
        'client.status_changed',
        'client.updated',
      ].sort(),
    );
    const serialized = JSON.stringify(audit.items);
    expect(serialized).not.toContain(rawSecret!);
    expect(serialized).not.toContain(rotated.rawSecret);
    expect(serialized).toContain(rotated.fingerprint);
  });
});
