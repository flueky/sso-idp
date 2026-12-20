import { randomUUID } from 'node:crypto';
import { exportJWK, generateKeyPair } from 'jose';
import type { Pool } from 'pg';
import { withTransaction } from '../../db/pool.js';
import { getSettings } from '../settings/service.js';
import { decryptSecret, encryptSecret } from './keyring.js';

export type SigningKeyStatus = 'active' | 'next' | 'retired' | 'revoked';

export interface JsonWebKey {
  kty?: string;
  kid?: string;
  n?: string;
  e?: string;
  d?: string;
  p?: string;
  q?: string;
  dp?: string;
  dq?: string;
  qi?: string;
  alg?: string;
  use?: string;
  [key: string]: unknown;
}

export interface SigningKey {
  id: string;
  kid: string;
  alg: 'RS256';
  publicJwk: JsonWebKey;
  status: SigningKeyStatus;
  createdAt: Date;
  activatedAt: Date | null;
  retiredAt: Date | null;
  notAfter: Date | null;
}

export class NoActiveSigningKeyError extends Error {
  constructor(message = 'no active signing key') {
    super(message);
    this.name = 'NoActiveSigningKeyError';
  }
}

interface SigningKeyRow {
  id: string;
  kid: string;
  alg: string;
  public_jwk: JsonWebKey;
  status: SigningKeyStatus;
  created_at: Date | string;
  activated_at: Date | string | null;
  retired_at: Date | string | null;
  not_after: Date | string | null;
}

const SIGNING_KEY_COLUMNS =
  'id, kid, alg, public_jwk, status, created_at, activated_at, retired_at, not_after';

const PUBLISHABLE_KEY_WHERE =
  "status = 'active' OR (status = 'retired' AND (not_after IS NULL OR not_after > $1))";

const PUBLISHABLE_KEY_ORDER =
  "ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, created_at DESC, kid ASC";

function toDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
}

function toNullableDate(value: Date | string | null): Date | null {
  return value === null ? null : toDate(value);
}

function mapRow(row: SigningKeyRow): SigningKey {
  return {
    id: row.id,
    kid: row.kid,
    alg: 'RS256',
    publicJwk: sanitizePublicJwk(row.kid, row.public_jwk),
    status: row.status,
    createdAt: toDate(row.created_at),
    activatedAt: toNullableDate(row.activated_at),
    retiredAt: toNullableDate(row.retired_at),
    notAfter: toNullableDate(row.not_after),
  };
}

function sanitizePublicJwk(kid: string, jwk: JsonWebKey): JsonWebKey {
  if (typeof jwk.n !== 'string' || typeof jwk.e !== 'string') {
    throw new Error(`signing key ${kid} has an invalid public JWK`);
  }
  return {
    kid,
    kty: 'RSA',
    n: jwk.n,
    e: jwk.e,
    alg: 'RS256',
    use: 'sig',
  };
}

interface GeneratedSigningKey {
  kid: string;
  publicJwk: JsonWebKey;
  privateKeyCiphertext: Buffer;
}

async function generateSigningKey(encryptionKey: Buffer): Promise<GeneratedSigningKey> {
  const { publicKey, privateKey } = await generateKeyPair('RS256', {
    extractable: true,
    modulusLength: 2048,
  });
  const exportedPublic = await exportJWK(publicKey);
  const exportedPrivate = await exportJWK(privateKey);
  if (
    typeof exportedPublic.n !== 'string' ||
    typeof exportedPublic.e !== 'string' ||
    typeof exportedPrivate.d !== 'string' ||
    typeof exportedPrivate.p !== 'string' ||
    typeof exportedPrivate.q !== 'string' ||
    typeof exportedPrivate.dp !== 'string' ||
    typeof exportedPrivate.dq !== 'string' ||
    typeof exportedPrivate.qi !== 'string'
  ) {
    throw new Error('failed to export generated RSA signing key');
  }

  const kid = randomUUID();
  const publicJwk: JsonWebKey = {
    kid,
    kty: 'RSA',
    n: exportedPublic.n,
    e: exportedPublic.e,
    alg: 'RS256',
    use: 'sig',
  };
  const privateJwk: JsonWebKey = {
    kid,
    kty: 'RSA',
    n: exportedPublic.n,
    e: exportedPublic.e,
    d: exportedPrivate.d,
    p: exportedPrivate.p,
    q: exportedPrivate.q,
    dp: exportedPrivate.dp,
    dq: exportedPrivate.dq,
    qi: exportedPrivate.qi,
    alg: 'RS256',
    use: 'sig',
  };
  const privateKeyCiphertext = encryptSecret(encryptionKey, JSON.stringify(privateJwk));

  return { kid, publicJwk, privateKeyCiphertext };
}

async function selectActiveKey(db: Pool, lock = false): Promise<SigningKeyRow | null> {
  const result = await db.query<SigningKeyRow>(
    `SELECT ${SIGNING_KEY_COLUMNS} FROM signing_keys WHERE status = 'active'${
      lock ? ' FOR UPDATE' : ''
    } LIMIT 1`,
  );
  return result.rows[0] ?? null;
}

export async function ensureInitialSigningKey(
  pool: Pool,
  encryptionKey: Buffer,
): Promise<SigningKey> {
  const existing = await selectActiveKey(pool);
  if (existing !== null) {
    return mapRow(existing);
  }

  const generated = await generateSigningKey(encryptionKey);
  const inserted = await pool.query<SigningKeyRow>(
    `INSERT INTO signing_keys (
       id, kid, alg, public_jwk, private_key_ciphertext, status, created_at, activated_at
     )
     VALUES ($1, $2, 'RS256', $3::jsonb, $4, 'active', now(), now())
     ON CONFLICT (status) WHERE status = 'active' DO NOTHING
     RETURNING ${SIGNING_KEY_COLUMNS}`,
    [
      randomUUID(),
      generated.kid,
      JSON.stringify(generated.publicJwk),
      generated.privateKeyCiphertext,
    ],
  );
  if (inserted.rows[0]) {
    return mapRow(inserted.rows[0]);
  }

  const raced = await selectActiveKey(pool);
  if (raced === null) {
    throw new Error('failed to ensure initial signing key');
  }
  return mapRow(raced);
}

export async function assertActiveSigningKey(pool: Pool): Promise<void> {
  const result = await pool.query(`SELECT 1 FROM signing_keys WHERE status = 'active' LIMIT 1`);
  if ((result.rowCount ?? 0) === 0) {
    throw new NoActiveSigningKeyError();
  }
}

export async function createNextSigningKey(
  pool: Pool,
  encryptionKey: Buffer,
): Promise<SigningKey> {
  const generated = await generateSigningKey(encryptionKey);
  return withTransaction(pool, async (client) => {
    await client.query(`UPDATE signing_keys SET status = 'revoked' WHERE status = 'next'`);
    const inserted = await client.query<SigningKeyRow>(
      `INSERT INTO signing_keys (
         id, kid, alg, public_jwk, private_key_ciphertext, status, created_at
       )
       VALUES ($1, $2, 'RS256', $3::jsonb, $4, 'next', now())
       RETURNING ${SIGNING_KEY_COLUMNS}`,
      [
        randomUUID(),
        generated.kid,
        JSON.stringify(generated.publicJwk),
        generated.privateKeyCiphertext,
      ],
    );
    const row = inserted.rows[0];
    if (!row) {
      throw new Error('failed to create next signing key');
    }
    return mapRow(row);
  });
}

export async function activatePendingSigningKey(
  pool: Pool,
  now: Date = new Date(),
): Promise<void> {
  await withTransaction(pool, async (client) => {
    const pending = await client.query<{ id: string }>(
      `SELECT id FROM signing_keys WHERE status = 'next' FOR UPDATE`,
    );
    const nextRow = pending.rows[0];
    if (!nextRow) {
      return;
    }

    const settings = await getSettings(client);
    const notAfter = new Date(now.getTime() + settings.signingKeyRetentionSeconds * 1000);

    await client.query(
      `UPDATE signing_keys
       SET status = 'retired', retired_at = $1, not_after = $2
       WHERE status = 'active'`,
      [now, notAfter],
    );
    await client.query(
      `UPDATE signing_keys
       SET status = 'active', activated_at = $1
       WHERE id = $2`,
      [now, nextRow.id],
    );
  });
}

export async function listSigningKeys(pool: Pool): Promise<SigningKey[]> {
  const result = await pool.query<SigningKeyRow>(
    `SELECT ${SIGNING_KEY_COLUMNS} FROM signing_keys ORDER BY created_at DESC, kid ASC`,
  );
  return result.rows.map(mapRow);
}

export async function getPublicJwks(
  pool: Pool,
  now: Date = new Date(),
): Promise<{ keys: JsonWebKey[] }> {
  const result = await pool.query<{ kid: string; public_jwk: JsonWebKey }>(
    `SELECT kid, public_jwk FROM signing_keys
     WHERE ${PUBLISHABLE_KEY_WHERE}
     ${PUBLISHABLE_KEY_ORDER}`,
    [now],
  );
  return {
    keys: result.rows.map((row) => sanitizePublicJwk(row.kid, row.public_jwk)),
  };
}

export async function getProviderJwks(
  pool: Pool,
  encryptionKey: Buffer,
  now: Date = new Date(),
): Promise<{ keys: JsonWebKey[] }> {
  const result = await pool.query<{ kid: string; private_key_ciphertext: Buffer }>(
    `SELECT kid, private_key_ciphertext FROM signing_keys
     WHERE ${PUBLISHABLE_KEY_WHERE}
     ${PUBLISHABLE_KEY_ORDER}`,
    [now],
  );
  return {
    keys: result.rows.map((row) => {
      const decrypted = JSON.parse(
        decryptSecret(encryptionKey, row.private_key_ciphertext),
      ) as JsonWebKey;
      if (
        typeof decrypted.d !== 'string' ||
        typeof decrypted.n !== 'string' ||
        typeof decrypted.e !== 'string'
      ) {
        throw new Error(`signing key ${row.kid} has an invalid private JWK`);
      }
      const providerJwk: JsonWebKey = {
        kid: row.kid,
        kty: 'RSA',
        n: decrypted.n,
        e: decrypted.e,
        d: decrypted.d,
        p: decrypted.p,
        q: decrypted.q,
        dp: decrypted.dp,
        dq: decrypted.dq,
        qi: decrypted.qi,
        alg: 'RS256',
        use: 'sig',
      };
      return providerJwk;
    }),
  };
}
