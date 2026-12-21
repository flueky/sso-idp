import { createHash } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createPostgresAdapter } from '../../src/modules/oidc/adapter.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

interface OidcModelRow {
  model: string;
  id_hash: string;
  payload: Record<string, unknown>;
  grant_id: string | null;
  uid: string | null;
  user_code: string | null;
  account_id: string | null;
  expires_at: Date | null;
  consumed_at: Date | null;
  created_at: Date;
}

async function getModelRow(
  pool: Pool,
  model: string,
  id: string,
): Promise<OidcModelRow | undefined> {
  const result = await pool.query<OidcModelRow>(
    `SELECT model, id_hash, payload, grant_id, uid, user_code, account_id,
            expires_at, consumed_at, created_at
       FROM oidc_models
      WHERE model = $1 AND id_hash = $2`,
    [model, sha256Hex(id)],
  );
  return result.rows[0];
}

describe('PostgreSQL OIDC adapter', () => {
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

  it('stores a hashed id and raw payload, indexes extracted fields, and finds by id and uid', async () => {
    const adapter = createPostgresAdapter(pool)('Session');
    const payload = { accountId: 'u1', grantId: 'g1', uid: 's1' };
    const before = Date.now();
    await adapter.upsert('abc', payload, 60);
    const after = Date.now();

    const row = await getModelRow(pool, 'Session', 'abc');
    expect(row).toBeDefined();
    expect(row!.model).toBe('Session');
    expect(row!.id_hash).toBe(sha256Hex('abc'));
    expect(row!.id_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(row!.id_hash).not.toBe('abc');
    expect(row!.payload).toEqual(payload);
    expect(row!.grant_id).toBe('g1');
    expect(row!.uid).toBe('s1');
    expect(row!.user_code).toBeNull();
    expect(row!.account_id).toBe('u1');
    expect(row!.consumed_at).toBeNull();
    expect(row!.expires_at).toBeInstanceOf(Date);
    expect(row!.expires_at!.getTime()).toBeGreaterThanOrEqual(before + 60_000 - 1_000);
    expect(row!.expires_at!.getTime()).toBeLessThanOrEqual(after + 60_000 + 1_000);

    const columns = await pool.query<{ column_name: string }>(
      `SELECT column_name
         FROM information_schema.columns
        WHERE table_name = 'oidc_models'`,
    );
    expect(columns.rows.map((column) => column.column_name)).not.toContain('id');
    expect(JSON.stringify(row)).not.toContain('"abc"');

    await expect(adapter.find('abc')).resolves.toEqual(payload);
    await expect(adapter.find('missing')).resolves.toBeUndefined();
    await expect(adapter.findByUid('s1')).resolves.toEqual(payload);
    await expect(adapter.findByUid('missing-uid')).resolves.toBeUndefined();
  });

  it('updates an existing row in place and refreshes secondary index columns', async () => {
    const adapter = createPostgresAdapter(pool)('Session');
    await adapter.upsert('abc', { accountId: 'u1', grantId: 'g1', uid: 's1' }, 60);
    const original = await getModelRow(pool, 'Session', 'abc');

    await adapter.upsert('abc', { accountId: 'u2', uid: 's2' }, 120);
    const updated = await getModelRow(pool, 'Session', 'abc');
    expect(updated).toBeDefined();
    expect(updated!.payload).toEqual({ accountId: 'u2', uid: 's2' });
    expect(updated!.account_id).toBe('u2');
    expect(updated!.uid).toBe('s2');
    expect(updated!.grant_id).toBeNull();
    expect(updated!.created_at.getTime()).toBe(original!.created_at.getTime());

    const count = await pool.query<{ count: string }>(
      'SELECT count(*)::text AS count FROM oidc_models',
    );
    expect(count.rows[0]!.count).toBe('1');
    await expect(adapter.findByUid('s1')).resolves.toBeUndefined();
    await expect(adapter.findByUid('s2')).resolves.toEqual({ accountId: 'u2', uid: 's2' });
  });

  it('extracts snake_case and provider-specific nested payload index keys', async () => {
    const factory = createPostgresAdapter(pool);
    const deviceAdapter = factory('DeviceCode');
    const snakePayload = {
      grant_id: 'g-snake',
      user_code: 'code-snake',
      account_id: 'u-snake',
      uid: 's-snake',
    };
    await deviceAdapter.upsert('dev1', snakePayload, 60);

    const deviceRow = await getModelRow(pool, 'DeviceCode', 'dev1');
    expect(deviceRow).toBeDefined();
    expect(deviceRow!.grant_id).toBe('g-snake');
    expect(deviceRow!.user_code).toBe('code-snake');
    expect(deviceRow!.account_id).toBe('u-snake');
    expect(deviceRow!.uid).toBe('s-snake');
    await expect(deviceAdapter.findByUserCode('code-snake')).resolves.toEqual(snakePayload);
    await expect(deviceAdapter.findByUid('s-snake')).resolves.toEqual(snakePayload);

    const codeAdapter = factory('AuthorizationCode');
    await codeAdapter.upsert(
      'code-nested',
      { accountId: 'u-code', grantId: 'g-code', sessionUid: 's-code' },
      60,
    );
    const codeRow = await getModelRow(pool, 'AuthorizationCode', 'code-nested');
    expect(codeRow!.account_id).toBe('u-code');
    expect(codeRow!.grant_id).toBe('g-code');
    expect(codeRow!.uid).toBe('s-code');

    const interactionAdapter = factory('Interaction');
    await interactionAdapter.upsert(
      'interaction-1',
      {
        grantId: 'g-interaction',
        session: { uid: 's-interaction', accountId: 'u-session' },
        result: { login: { accountId: 'u-login' } },
      },
      60,
    );
    const interactionRow = await getModelRow(pool, 'Interaction', 'interaction-1');
    expect(interactionRow!.grant_id).toBe('g-interaction');
    expect(interactionRow!.uid).toBe('s-interaction');
    expect(interactionRow!.account_id).toBe('u-session');

    const resultOnlyAdapter = factory('Interaction');
    await resultOnlyAdapter.upsert(
      'interaction-2',
      { result: { login: { accountId: 'u-login-only' } } },
      60,
    );
    const resultOnlyRow = await getModelRow(pool, 'Interaction', 'interaction-2');
    expect(resultOnlyRow!.account_id).toBe('u-login-only');
  });

  it('filters expired rows in find/findByUid/findByUserCode and treats missing expires_at as non-expiring', async () => {
    const adapter = createPostgresAdapter(pool)('DeviceCode');
    const validPayload = { accountId: 'u1', uid: 'u-valid', userCode: 'code-valid' };
    await adapter.upsert('valid', validPayload, 60);
    await adapter.upsert('expired', { uid: 'u-expired', userCode: 'code-expired' }, 60);
    await adapter.upsert('permanent', { uid: 'u-perm', userCode: 'code-perm' });

    await pool.query(
      `UPDATE oidc_models
          SET expires_at = now() - interval '1 second'
        WHERE model = 'DeviceCode' AND id_hash = $1`,
      [sha256Hex('expired')],
    );

    await expect(adapter.find('valid')).resolves.toEqual(validPayload);
    await expect(adapter.findByUid('u-valid')).resolves.toEqual(validPayload);
    await expect(adapter.findByUserCode('code-valid')).resolves.toEqual(validPayload);

    await expect(adapter.find('expired')).resolves.toBeUndefined();
    await expect(adapter.findByUid('u-expired')).resolves.toBeUndefined();
    await expect(adapter.findByUserCode('code-expired')).resolves.toBeUndefined();
    await expect(adapter.consume('expired')).rejects.toBeInstanceOf(Error);

    const permanentRow = await getModelRow(pool, 'DeviceCode', 'permanent');
    expect(permanentRow!.expires_at).toBeNull();
    await expect(adapter.find('permanent')).resolves.toEqual({
      uid: 'u-perm',
      userCode: 'code-perm',
    });
    await expect(adapter.findByUserCode('code-perm')).resolves.toEqual({
      uid: 'u-perm',
      userCode: 'code-perm',
    });
  });

  it('consumes an authorization code exactly once under concurrency and marks the payload consumed', async () => {
    const adapter = createPostgresAdapter(pool)('AuthorizationCode');
    const payload = { accountId: 'u1', grantId: 'g1', sessionUid: 's1' };
    await adapter.upsert('code1', payload, 60);

    const results = await Promise.allSettled([
      adapter.consume('code1'),
      adapter.consume('code1'),
    ]);
    const fulfilled = results.filter((result) => result.status === 'fulfilled');
    const rejected = results.filter(
      (result): result is PromiseRejectedResult => result.status === 'rejected',
    );
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(rejected[0]!.reason).toBeInstanceOf(Error);

    const row = await getModelRow(pool, 'AuthorizationCode', 'code1');
    expect(row!.consumed_at).toBeInstanceOf(Date);

    const found = await adapter.find('code1');
    expect(found).toMatchObject(payload);
    expect(found!.consumed).toEqual(expect.any(Number));
    await expect(adapter.consume('code1')).rejects.toBeInstanceOf(Error);
    await expect(adapter.consume('missing')).rejects.toBeInstanceOf(Error);
  });

  it('destroys a row by hashed id without touching other models or missing ids', async () => {
    const factory = createPostgresAdapter(pool);
    const sessionAdapter = factory('Session');
    const codeAdapter = factory('AuthorizationCode');
    await sessionAdapter.upsert('same-id', { uid: 's-session' }, 60);
    await codeAdapter.upsert('same-id', { uid: 's-code' }, 60);

    await sessionAdapter.destroy('same-id');
    await expect(sessionAdapter.find('same-id')).resolves.toBeUndefined();
    await expect(getModelRow(pool, 'Session', 'same-id')).resolves.toBeUndefined();
    await expect(codeAdapter.find('same-id')).resolves.toEqual({ uid: 's-code' });

    await expect(sessionAdapter.destroy('missing')).resolves.toBeUndefined();
  });

  it('revokes every model row sharing a grant id while keeping other grants', async () => {
    const factory = createPostgresAdapter(pool);
    const sessionAdapter = factory('Session');
    const codeAdapter = factory('AuthorizationCode');
    const accessAdapter = factory('AccessToken');

    await sessionAdapter.upsert('sess-1', { accountId: 'u1', grantId: 'g1', uid: 'sess-uid-1' }, 60);
    await codeAdapter.upsert('code-1', { accountId: 'u1', grantId: 'g1', sessionUid: 'sess-uid-1' }, 60);
    await accessAdapter.upsert('at-1', { accountId: 'u1', grantId: 'g1', sessionUid: 'sess-uid-1' }, 60);
    await sessionAdapter.upsert('sess-2', { accountId: 'u2', grantId: 'g2', uid: 'sess-uid-2' }, 60);
    await codeAdapter.upsert('code-2', { accountId: 'u2', grantId: 'g2', sessionUid: 'sess-uid-2' }, 60);

    await sessionAdapter.revokeByGrantId('g1');

    await expect(sessionAdapter.find('sess-1')).resolves.toBeUndefined();
    await expect(codeAdapter.find('code-1')).resolves.toBeUndefined();
    await expect(accessAdapter.find('at-1')).resolves.toBeUndefined();
    await expect(sessionAdapter.find('sess-2')).resolves.toBeDefined();
    await expect(codeAdapter.find('code-2')).resolves.toBeDefined();

    const remaining = await pool.query<{ grant_id: string | null }>(
      'SELECT grant_id FROM oidc_models ORDER BY grant_id',
    );
    expect(remaining.rows.map((row) => row.grant_id)).toEqual(['g2', 'g2']);
  });

  it('rejects duplicate ReplayDetection inserts until the existing entry expires', async () => {
    const adapter = createPostgresAdapter(pool)('ReplayDetection');
    const payload = { jti: 'jti1', iss: 'https://idp.example.com', kind: 'ReplayDetection' };
    await adapter.upsert('jti1', payload, 60);

    const firstRow = await getModelRow(pool, 'ReplayDetection', 'jti1');
    expect(firstRow).toBeDefined();
    expect(firstRow!.expires_at).toBeInstanceOf(Date);
    expect(firstRow!.grant_id).toBeNull();
    expect(firstRow!.uid).toBeNull();
    expect(firstRow!.user_code).toBeNull();
    expect(firstRow!.account_id).toBeNull();

    await expect(adapter.upsert('jti1', payload, 60)).rejects.toThrow(/already exists/i);
    await expect(
      adapter.upsert('jti1', { ...payload, iss: 'https://other.example.com' }, 60),
    ).rejects.toThrow(/already exists/i);
    const unchanged = await getModelRow(pool, 'ReplayDetection', 'jti1');
    expect(unchanged!.payload.iss).toBe('https://idp.example.com');

    await pool.query(
      `UPDATE oidc_models
          SET expires_at = now() - interval '1 second'
        WHERE model = 'ReplayDetection' AND id_hash = $1`,
      [sha256Hex('jti1')],
    );
    await adapter.upsert('jti1', { ...payload, iss: 'https://new.example.com' }, 60);
    const refreshed = await getModelRow(pool, 'ReplayDetection', 'jti1');
    expect(refreshed!.payload.iss).toBe('https://new.example.com');
    expect(refreshed!.expires_at!.getTime()).toBeGreaterThan(Date.now());
    expect(refreshed!.consumed_at).toBeNull();
  });

  it('treats a ReplayDetection row without expiry as unexpired and rejects its overwrite', async () => {
    const adapter = createPostgresAdapter(pool)('ReplayDetection');
    const payload = { jti: 'jti-null', iss: 'https://idp.example.com', kind: 'ReplayDetection' };
    await adapter.upsert('jti-null', payload);

    const row = await getModelRow(pool, 'ReplayDetection', 'jti-null');
    expect(row!.expires_at).toBeNull();
    await expect(adapter.upsert('jti-null', payload, 60)).rejects.toThrow(/already exists/i);
  });

  it('atomically admits only one of two concurrent ReplayDetection inserts', async () => {
    const adapter = createPostgresAdapter(pool)('ReplayDetection');
    const payload = { jti: 'jti-race', iss: 'https://idp.example.com', kind: 'ReplayDetection' };
    const results = await Promise.allSettled([
      adapter.upsert('jti-race', payload, 60),
      adapter.upsert('jti-race', payload, 60),
    ]);
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((result) => result.status === 'rejected')).toHaveLength(1);
    await expect(getModelRow(pool, 'ReplayDetection', 'jti-race')).resolves.toBeDefined();
  });
});
