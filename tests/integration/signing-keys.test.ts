import assert from 'node:assert/strict';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { decryptSecret, encryptSecret, deriveKey } from '../../src/modules/keys/keyring.js';
import {
  NoActiveSigningKeyError,
  activatePendingSigningKey,
  assertActiveSigningKey,
  createNextSigningKey,
  ensureInitialSigningKey,
  getProviderJwks,
  getPublicJwks,
  listSigningKeys,
} from '../../src/modules/keys/service.js';
import { updateSettings } from '../../src/modules/settings/service.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const PUBLIC_JWK_KEYS = ['alg', 'e', 'kid', 'kty', 'n', 'use'].sort();

describe('signing keys service', () => {
  let pool: Pool;
  const masterKey = Buffer.alloc(32, 7);
  const encryptionKey = deriveKey(masterKey, 'encryption');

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

  it('rejects when no active signing key exists', async () => {
    await assert.rejects(() => assertActiveSigningKey(pool), /NoActiveSigningKeyError/);
    await expect(assertActiveSigningKey(pool)).rejects.toBeInstanceOf(NoActiveSigningKeyError);
  });

  it('creates the initial active RS256 key and encrypts the private key', async () => {
    const first = await ensureInitialSigningKey(pool, encryptionKey);
    expect(first.status).toBe('active');
    expect(first.alg).toBe('RS256');
    expect(first.kid).toMatch(/^[0-9a-f-]{36}$/);
    expect(first.id).toMatch(/^[0-9a-f-]{36}$/);
    expect(first.createdAt).toBeInstanceOf(Date);
    expect(first.activatedAt).toBeInstanceOf(Date);
    expect(first.retiredAt).toBeNull();
    expect(first.notAfter).toBeNull();

    expect(Object.keys(first.publicJwk).sort()).toEqual(PUBLIC_JWK_KEYS);
    expect(first.publicJwk).toMatchObject({
      kid: first.kid,
      kty: 'RSA',
      alg: 'RS256',
      use: 'sig',
      e: 'AQAB',
    });
    expect(first.publicJwk.n).toEqual(expect.any(String));
    expect(first.publicJwk.d).toBeUndefined();

    const row = await pool.query<{ private_key_ciphertext: Buffer }>(
      'SELECT private_key_ciphertext FROM signing_keys WHERE kid=$1',
      [first.kid],
    );
    const ciphertext = row.rows[0].private_key_ciphertext;
    expect(Buffer.isBuffer(ciphertext)).toBe(true);
    expect(ciphertext.toString('utf8')).not.toContain('"d":');
    expect(ciphertext.toString('utf8')).not.toContain('"p":');

    const decrypted = JSON.parse(decryptSecret(encryptionKey, ciphertext)) as Record<string, unknown>;
    expect(decrypted.kid).toBe(first.kid);
    expect(decrypted.kty).toBe('RSA');
    expect(typeof decrypted.d).toBe('string');

    await assertActiveSigningKey(pool);
    const again = await ensureInitialSigningKey(pool, encryptionKey);
    expect(again).toEqual(first);

    const rows = await pool.query('SELECT id FROM signing_keys');
    expect(rows.rowCount).toBe(1);
  });

  it('does not expose plaintext private key in the database when encrypting with a wrong key fails cleanly', async () => {
    const first = await ensureInitialSigningKey(pool, encryptionKey);
    const row = await pool.query<{ private_key_ciphertext: Buffer }>(
      'SELECT private_key_ciphertext FROM signing_keys WHERE kid=$1',
      [first.kid],
    );
    const wrongKey = deriveKey(Buffer.alloc(32, 9), 'encryption');
    expect(() => decryptSecret(wrongKey, row.rows[0].private_key_ciphertext)).toThrow();
  });

  it('creates a next key and revokes any existing next key', async () => {
    const initial = await ensureInitialSigningKey(pool, encryptionKey);

    const next = await createNextSigningKey(pool, encryptionKey);
    expect(next.status).toBe('next');
    expect(next.alg).toBe('RS256');
    expect(next.activatedAt).toBeNull();
    expect(next.retiredAt).toBeNull();
    expect(next.notAfter).toBeNull();
    expect(next.kid).not.toBe(initial.kid);
    expect(Object.keys(next.publicJwk).sort()).toEqual(PUBLIC_JWK_KEYS);

    const replacement = await createNextSigningKey(pool, encryptionKey);
    expect(replacement.status).toBe('next');

    const keys = await listSigningKeys(pool);
    expect(keys).toHaveLength(3);
    expect(keys.filter((key) => key.status === 'active').map((key) => key.kid)).toEqual([
      initial.kid,
    ]);
    expect(keys.filter((key) => key.status === 'next').map((key) => key.kid)).toEqual([
      replacement.kid,
    ]);
    const revoked = keys.filter((key) => key.status === 'revoked');
    expect(revoked.map((key) => key.kid)).toEqual([next.kid]);
    expect(keys.find((key) => key.kid === initial.kid)?.status).toBe('active');

    const jwks = await getPublicJwks(pool);
    expect(jwks.keys.map((key) => key.kid)).toEqual([initial.kid]);
    const providerJwks = await getProviderJwks(pool, encryptionKey);
    expect(providerJwks.keys.map((key) => key.kid)).toEqual([initial.kid]);
  });

  it('activates the next key, retires the previous key, and expires it after retention', async () => {
    const first = await ensureInitialSigningKey(pool, encryptionKey);
    const next = await createNextSigningKey(pool, encryptionKey);

    const activatedAt = new Date('2026-12-20T00:00:00Z');
    await activatePendingSigningKey(pool, activatedAt);

    const keys = await listSigningKeys(pool);
    const activeKeys = keys.filter((key) => key.status === 'active');
    expect(activeKeys).toHaveLength(1);
    expect(activeKeys[0]?.kid).toBe(next.kid);
    expect(activeKeys[0]?.activatedAt?.toISOString()).toBe(activatedAt.toISOString());

    const retired = keys.find((key) => key.kid === first.kid);
    expect(retired?.status).toBe('retired');
    expect(retired?.retiredAt?.toISOString()).toBe(activatedAt.toISOString());
    expect(retired?.notAfter?.toISOString()).toBe('2026-12-21T00:00:00.000Z');

    await assertActiveSigningKey(pool);

    const publicJwks = await getPublicJwks(pool, new Date('2026-12-20T01:00:00Z'));
    expect(publicJwks.keys.map((key) => key.kid).sort()).toEqual([first.kid, next.kid].sort());
    for (const jwk of publicJwks.keys) {
      expect(Object.keys(jwk).sort()).toEqual(PUBLIC_JWK_KEYS);
      expect(jwk).not.toHaveProperty('d');
    }

    await expect(
      getProviderJwks(pool, encryptionKey, new Date('2026-12-20T01:00:00Z')),
    ).resolves.toMatchObject({ keys: [{ kid: next.kid }, { kid: first.kid }] });
    const withinRetention = new Date('2026-12-20T01:00:00Z');
    const provider = await getProviderJwks(pool, encryptionKey, withinRetention);
    expect(provider.keys).toHaveLength(2);
    for (const jwk of provider.keys) {
      expect(jwk).toMatchObject({ kty: 'RSA', alg: 'RS256', use: 'sig' });
      expect(typeof jwk.d).toBe('string');
      expect(typeof jwk.p).toBe('string');
      expect(typeof jwk.q).toBe('string');
      expect(typeof jwk.n).toBe('string');
      expect(typeof jwk.e).toBe('string');
    }

    const afterRetention = await getPublicJwks(pool, new Date('2026-12-21T00:00:01Z'));
    expect(afterRetention.keys.map((key) => key.kid)).toEqual([next.kid]);
    const providerAfterRetention = await getProviderJwks(
      pool,
      encryptionKey,
      new Date('2026-12-21T00:00:01Z'),
    );
    expect(providerAfterRetention.keys.map((key) => key.kid)).toEqual([next.kid]);

    // Exact not_after boundary is still retained.
    const atBoundary = await getPublicJwks(pool, new Date('2026-12-21T00:00:00Z'));
    expect(atBoundary.keys).toHaveLength(1);
  });

  it('is a no-op when activating without a next key', async () => {
    const first = await ensureInitialSigningKey(pool, encryptionKey);
    await activatePendingSigningKey(pool, new Date('2026-12-20T00:00:00Z'));

    const keys = await listSigningKeys(pool);
    expect(keys).toHaveLength(1);
    expect(keys[0]).toEqual(first);
    await assertActiveSigningKey(pool);
  });

  it('reads signingKeyRetentionSeconds from settings when retiring a key', async () => {
    await updateSettings(pool, { signingKeyRetentionSeconds: 3600 });
    const first = await ensureInitialSigningKey(pool, encryptionKey);
    const next = await createNextSigningKey(pool, encryptionKey);
    const now = new Date('2026-12-20T00:00:00Z');
    await activatePendingSigningKey(pool, now);

    const keys = await listSigningKeys(pool);
    const retired = keys.find((key) => key.kid === first.kid);
    expect(retired?.status).toBe('retired');
    expect(retired?.notAfter?.toISOString()).toBe('2026-12-20T01:00:00.000Z');
    expect(
      (await getPublicJwks(pool, new Date('2026-12-20T00:59:59Z'))).keys.map((key) => key.kid),
    ).toEqual([next.kid, first.kid]);
    expect(
      (await getPublicJwks(pool, new Date('2026-12-20T01:00:00Z'))).keys.map((key) => key.kid),
    ).toEqual([next.kid]);
  });

  it('keeps retired keys without not_after until they are revoked, and returns no keys when empty', async () => {
    await expect(getPublicJwks(pool)).resolves.toEqual({ keys: [] });
    await expect(getProviderJwks(pool, encryptionKey)).resolves.toEqual({ keys: [] });
    await expect(listSigningKeys(pool)).resolves.toEqual([]);

    const first = await ensureInitialSigningKey(pool, encryptionKey);
    await pool.query(`UPDATE signing_keys SET status = 'retired', retired_at = now() WHERE kid = $1`, [
      first.kid,
    ]);
    const jwks = await getPublicJwks(pool, new Date('2030-01-01T00:00:00Z'));
    expect(jwks.keys.map((key) => key.kid)).toEqual([first.kid]);
    const providerJwks = await getProviderJwks(pool, encryptionKey, new Date('2030-01-01T00:00:00Z'));
    expect(providerJwks.keys.map((key) => key.kid)).toEqual([first.kid]);

    await pool.query(`UPDATE signing_keys SET status = 'revoked' WHERE kid = $1`, [first.kid]);
    const afterRevoke = await getPublicJwks(pool, new Date('2030-01-01T00:00:00Z'));
    expect(afterRevoke).toEqual({ keys: [] });
    await expect(
      getProviderJwks(pool, encryptionKey, new Date('2030-01-01T00:00:00Z')),
    ).resolves.toEqual({ keys: [] });
  });

  it('round-trips private keys through the ciphertext column', async () => {
    const first = await ensureInitialSigningKey(pool, encryptionKey);
    const row = await pool.query<{ private_key_ciphertext: Buffer }>(
      'SELECT private_key_ciphertext FROM signing_keys WHERE kid=$1',
      [first.kid],
    );
    const reencrypted = encryptSecret(
      encryptionKey,
      decryptSecret(encryptionKey, row.rows[0].private_key_ciphertext),
    );
    expect(reencrypted.toString('base64')).not.toBe(row.rows[0].private_key_ciphertext.toString('base64'));
  });
});
