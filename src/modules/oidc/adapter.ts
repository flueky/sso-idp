import { createHash } from 'node:crypto';
import type { Pool } from 'pg';
import type { Adapter, AdapterFactory, AdapterPayload } from 'oidc-provider';

const REPLAY_DETECTION_MODEL = 'ReplayDetection';

const INDEX_KEYS = {
  grantId: ['grantId', 'grant_id'],
  uid: ['uid', 'sessionUid', 'session_uid', 'session.uid'],
  userCode: ['userCode', 'user_code'],
  accountId: [
    'accountId',
    'account_id',
    'session.accountId',
    'session.account_id',
    'result.login.accountId',
    'result.login.account_id',
  ],
} as const;

interface IndexedFields {
  grantId: string | null;
  uid: string | null;
  userCode: string | null;
  accountId: string | null;
}

interface PayloadRow {
  payload: AdapterPayload;
  consumed_at: Date | string | null;
}

function hashId(id: string): string {
  return createHash('sha256').update(id, 'utf8').digest('hex');
}

function readPath(payload: Record<string, unknown>, path: string): unknown {
  let current: unknown = payload;
  for (const segment of path.split('.')) {
    if (typeof current !== 'object' || current === null || Array.isArray(current)) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

function extractStringField(
  payload: Record<string, unknown>,
  paths: readonly string[],
): string | null {
  for (const path of paths) {
    const value = readPath(payload, path);
    if (typeof value === 'string' && value.length > 0) {
      return value;
    }
  }
  return null;
}

function extractIndexedFields(payload: AdapterPayload): IndexedFields {
  const record = payload as unknown as Record<string, unknown>;
  return {
    grantId: extractStringField(record, INDEX_KEYS.grantId),
    uid: extractStringField(record, INDEX_KEYS.uid),
    userCode: extractStringField(record, INDEX_KEYS.userCode),
    accountId: extractStringField(record, INDEX_KEYS.accountId),
  };
}

function serializePayload(payload: AdapterPayload): string {
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    throw new TypeError('OIDC adapter payload must be a JSON object');
  }
  const serialized = JSON.stringify(payload);
  if (typeof serialized !== 'string') {
    throw new TypeError('OIDC adapter payload must be JSON serializable');
  }
  return serialized;
}

function computeExpiresAt(expiresIn: number | undefined): Date | null {
  if (typeof expiresIn !== 'number') {
    return null;
  }
  if (!Number.isFinite(expiresIn)) {
    throw new TypeError('expiresIn must be a finite number');
  }
  return new Date(Date.now() + expiresIn * 1000);
}

function decodePayload(row: PayloadRow): AdapterPayload {
  if (row.consumed_at === null) {
    return row.payload;
  }
  const consumedAt = row.consumed_at instanceof Date ? row.consumed_at : new Date(row.consumed_at);
  return {
    ...row.payload,
    consumed: Math.floor(consumedAt.getTime() / 1000),
  };
}

class PostgresAdapter implements Adapter {
  constructor(
    private readonly pool: Pool,
    private readonly model: string,
  ) {}

  async upsert(id: string, payload: AdapterPayload, expiresIn?: number): Promise<void> {
    const fields = extractIndexedFields(payload);
    const params = [
      this.model,
      hashId(id),
      serializePayload(payload),
      fields.grantId,
      fields.uid,
      fields.userCode,
      fields.accountId,
      computeExpiresAt(expiresIn),
    ];

    if (this.model === REPLAY_DETECTION_MODEL) {
      // ReplayDetection requires an atomic insert-if-absent. A conflicting row may only be
      // replaced once it has a known expiry in the past; NULL expires_at means non-expiring.
      const result = await this.pool.query(
        `INSERT INTO oidc_models
           (model, id_hash, payload, grant_id, uid, user_code, account_id, expires_at, consumed_at)
         VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8, NULL)
         ON CONFLICT (model, id_hash) DO UPDATE
            SET payload = EXCLUDED.payload,
                grant_id = EXCLUDED.grant_id,
                uid = EXCLUDED.uid,
                user_code = EXCLUDED.user_code,
                account_id = EXCLUDED.account_id,
                expires_at = EXCLUDED.expires_at,
                consumed_at = NULL,
                created_at = now()
          WHERE oidc_models.expires_at IS NOT NULL
            AND oidc_models.expires_at <= now()
         RETURNING id_hash`,
        params,
      );
      if ((result.rowCount ?? 0) === 0) {
        throw new Error('oidc ReplayDetection entry already exists');
      }
      return;
    }

    await this.pool.query(
      `INSERT INTO oidc_models
         (model, id_hash, payload, grant_id, uid, user_code, account_id, expires_at, consumed_at)
       VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8, NULL)
       ON CONFLICT (model, id_hash) DO UPDATE
          SET payload = EXCLUDED.payload,
              grant_id = EXCLUDED.grant_id,
              uid = EXCLUDED.uid,
              user_code = EXCLUDED.user_code,
              account_id = EXCLUDED.account_id,
              expires_at = EXCLUDED.expires_at`,
      params,
    );
  }

  async find(id: string): Promise<AdapterPayload | undefined> {
    const result = await this.pool.query<PayloadRow>(
      `SELECT payload, consumed_at
         FROM oidc_models
        WHERE model = $1
          AND id_hash = $2
          AND (expires_at IS NULL OR expires_at > now())`,
      [this.model, hashId(id)],
    );
    const row = result.rows[0];
    return row ? decodePayload(row) : undefined;
  }

  async findByUid(uid: string): Promise<AdapterPayload | undefined> {
    const result = await this.pool.query<PayloadRow>(
      `SELECT payload, consumed_at
         FROM oidc_models
        WHERE model = $1
          AND uid = $2
          AND (expires_at IS NULL OR expires_at > now())
        ORDER BY created_at DESC, id_hash DESC
        LIMIT 1`,
      [this.model, uid],
    );
    const row = result.rows[0];
    return row ? decodePayload(row) : undefined;
  }

  async findByUserCode(userCode: string): Promise<AdapterPayload | undefined> {
    const result = await this.pool.query<PayloadRow>(
      `SELECT payload, consumed_at
         FROM oidc_models
        WHERE model = $1
          AND user_code = $2
          AND (expires_at IS NULL OR expires_at > now())
        ORDER BY created_at DESC, id_hash DESC
        LIMIT 1`,
      [this.model, userCode],
    );
    const row = result.rows[0];
    return row ? decodePayload(row) : undefined;
  }

  async consume(id: string): Promise<void> {
    const result = await this.pool.query(
      `UPDATE oidc_models
          SET consumed_at = now()
        WHERE model = $1
          AND id_hash = $2
          AND consumed_at IS NULL
          AND (expires_at IS NULL OR expires_at > now())`,
      [this.model, hashId(id)],
    );
    if ((result.rowCount ?? 0) === 0) {
      throw new Error('oidc model entry is missing, expired, or already consumed');
    }
  }

  async destroy(id: string): Promise<void> {
    await this.pool.query(
      `DELETE FROM oidc_models
        WHERE model = $1 AND id_hash = $2`,
      [this.model, hashId(id)],
    );
  }

  async revokeByGrantId(grantId: string): Promise<void> {
    await this.pool.query('DELETE FROM oidc_models WHERE grant_id = $1', [grantId]);
  }
}

export function createPostgresAdapter(pool: Pool): AdapterFactory {
  return (model: string): Adapter => new PostgresAdapter(pool, model);
}
