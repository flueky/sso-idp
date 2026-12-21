import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import type { ClientMetadata } from 'oidc-provider';
import { withTransaction, type Db } from '../../db/pool.js';
import { writeAudit, type AuditActor } from '../audit/service.js';
import { decryptSecret, encryptSecret } from '../keys/keyring.js';

export type ClientType = 'web' | 'spa' | 'native';
export type Scope = 'openid' | 'profile' | 'email';
export type TokenEndpointAuthMethod = 'client_secret_basic' | 'client_secret_post' | 'none';
export type ClientStatus = 'active' | 'disabled';

export interface ClientRecord {
  id: string;
  clientId: string;
  name: string;
  description: string | null;
  clientType: ClientType;
  tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  redirectUris: string[];
  allowedScopes: Scope[];
  accessTokenTtlSeconds: number | null;
  idTokenTtlSeconds: number | null;
  status: ClientStatus;
  createdAt: Date;
  updatedAt: Date;
}

export interface CreateClientInput {
  name: string;
  description?: string | null;
  clientType: ClientType;
  redirectUris: readonly string[];
  allowedScopes: readonly Scope[];
  tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
  accessTokenTtlSeconds?: number | null;
  idTokenTtlSeconds?: number | null;
}

export interface UpdateClientInput {
  name?: string;
  description?: string | null;
  redirectUris?: readonly string[];
  allowedScopes?: readonly Scope[];
  tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
  accessTokenTtlSeconds?: number | null;
  idTokenTtlSeconds?: number | null;
}

export interface ClientListFilter {
  q?: string;
  status?: ClientStatus;
}

export interface ProviderClientLoad {
  metadata: ClientMetadata;
  accessTokenTtlSeconds: number | null;
  idTokenTtlSeconds: number | null;
}

export class ClientValidationError extends Error {
  constructor(message = '客户端配置不合法') {
    super(message);
    this.name = 'ClientValidationError';
  }
}

export class ClientNotFoundError extends Error {
  constructor(message = '客户端不存在') {
    super(message);
    this.name = 'ClientNotFoundError';
  }
}

export class ClientStateError extends Error {
  constructor(message = '客户端当前状态不允许该操作') {
    super(message);
    this.name = 'ClientStateError';
  }
}

const CLIENT_TYPES: readonly ClientType[] = ['web', 'spa', 'native'];
const SCOPES: readonly Scope[] = ['openid', 'profile', 'email'];
const AUTH_METHODS: readonly TokenEndpointAuthMethod[] = [
  'client_secret_basic',
  'client_secret_post',
  'none',
];
const CLIENT_STATUSES: readonly ClientStatus[] = ['active', 'disabled'];

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const CLIENT_COLUMNS = `id, client_id, name, description, client_type,
  token_endpoint_auth_method, redirect_uris, allowed_scopes,
  access_token_ttl_seconds, id_token_ttl_seconds, status, created_at, updated_at`;

interface ClientRow {
  id: string;
  client_id: string;
  name: string;
  description: string | null;
  client_type: ClientType;
  token_endpoint_auth_method: TokenEndpointAuthMethod;
  redirect_uris: unknown;
  allowed_scopes: unknown;
  access_token_ttl_seconds: number | null;
  id_token_ttl_seconds: number | null;
  status: ClientStatus;
  created_at: Date | string;
  updated_at: Date | string;
}

interface ProviderClientRow extends ClientRow {
  secret_ciphertext: Buffer | null;
}

function isUuid(value: string): boolean {
  return UUID_PATTERN.test(value);
}

function hasControlChar(value: string): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function toDate(value: Date | string): Date {
  return value instanceof Date ? value : new Date(value);
}

function parseStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is string => typeof item === 'string');
}

function mapClientRow(row: ClientRow): ClientRecord {
  return {
    id: row.id,
    clientId: row.client_id,
    name: row.name,
    description: row.description,
    clientType: row.client_type,
    tokenEndpointAuthMethod: row.token_endpoint_auth_method,
    redirectUris: parseStringArray(row.redirect_uris),
    allowedScopes: parseStringArray(row.allowed_scopes) as Scope[],
    accessTokenTtlSeconds: row.access_token_ttl_seconds,
    idTokenTtlSeconds: row.id_token_ttl_seconds,
    status: row.status,
    createdAt: toDate(row.created_at),
    updatedAt: toDate(row.updated_at),
  };
}

function isPoolClient(db: Db): db is PoolClient {
  return typeof (db as Partial<PoolClient>).release === 'function';
}

async function runInTransaction<T>(db: Db, fn: (client: Db) => Promise<T>): Promise<T> {
  if (isPoolClient(db)) {
    return fn(db);
  }
  return withTransaction(db, fn);
}

async function resolveCreatedByAdminId(db: Db, actor: AuditActor): Promise<string | null> {
  if (actor.type !== 'admin' || !actor.id || !isUuid(actor.id)) {
    return null;
  }
  const result = await db.query('SELECT 1 FROM admin_users WHERE id = $1', [actor.id]);
  return (result.rowCount ?? 0) > 0 ? actor.id : null;
}

/**
 * Trims, validates, and deduplicates redirect URIs. Every URI must be an absolute
 * http/https URL without credentials, whitespace, control characters, or a fragment.
 */
export function validateRedirectUris(input: unknown): string[] {
  if (!Array.isArray(input)) {
    throw new ClientValidationError('redirect URI 列表格式不正确');
  }
  const uris: string[] = [];
  const seen = new Set<string>();
  for (const item of input) {
    if (typeof item !== 'string') {
      throw new ClientValidationError('redirect URI 必须是字符串');
    }
    const trimmed = item.trim();
    if (
      trimmed.length === 0 ||
      /\s/.test(trimmed) ||
      hasControlChar(trimmed) ||
      trimmed.includes('#')
    ) {
      throw new ClientValidationError('redirect URI 必须是绝对 http/https 地址且不能包含 fragment');
    }
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new ClientValidationError('redirect URI 必须是绝对 http/https 地址且不能包含 fragment');
    }
    if (
      (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
      parsed.hostname.length === 0 ||
      parsed.username.length > 0 ||
      parsed.password.length > 0
    ) {
      throw new ClientValidationError('redirect URI 必须是绝对 http/https 地址且不能包含 fragment');
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      uris.push(trimmed);
    }
  }
  if (uris.length === 0) {
    throw new ClientValidationError('至少需要登记一个 redirect URI');
  }
  return uris;
}

/**
 * Validates that scopes are a non-empty subset of openid/profile/email containing openid,
 * removing duplicates while preserving order.
 */
export function validateAllowedScopes(input: unknown): Scope[] {
  if (!Array.isArray(input) || input.length === 0) {
    throw new ClientValidationError('allowedScopes 必须包含 openid，且只能包含 openid、profile、email');
  }
  const scopes: Scope[] = [];
  const seen = new Set<Scope>();
  for (const item of input) {
    if (typeof item !== 'string' || !SCOPES.includes(item as Scope)) {
      throw new ClientValidationError('allowedScopes 必须包含 openid，且只能包含 openid、profile、email');
    }
    const scope = item as Scope;
    if (!seen.has(scope)) {
      seen.add(scope);
      scopes.push(scope);
    }
  }
  if (!seen.has('openid')) {
    throw new ClientValidationError('allowedScopes 必须包含 openid，且只能包含 openid、profile、email');
  }
  return scopes;
}

function validateClientType(value: unknown): ClientType {
  if (typeof value !== 'string' || !CLIENT_TYPES.includes(value as ClientType)) {
    throw new ClientValidationError('不支持的客户端类型');
  }
  return value as ClientType;
}

function validateTokenEndpointAuthMethod(value: unknown): TokenEndpointAuthMethod {
  if (typeof value !== 'string' || !AUTH_METHODS.includes(value as TokenEndpointAuthMethod)) {
    throw new ClientValidationError('不支持的客户端认证方式');
  }
  return value as TokenEndpointAuthMethod;
}

/**
 * Resolves the token endpoint auth method for a client type. Web clients default to
 * client_secret_basic and may use client_secret_post; spa/native clients are fixed to none.
 */
export function resolveTokenEndpointAuthMethod(
  clientType: ClientType,
  method?: string | null,
): TokenEndpointAuthMethod {
  const type = validateClientType(clientType);
  const explicit = method === undefined || method === null ? undefined : validateTokenEndpointAuthMethod(method);
  if (type === 'web') {
    if (explicit === undefined) {
      return 'client_secret_basic';
    }
    if (explicit !== 'client_secret_basic' && explicit !== 'client_secret_post') {
      throw new ClientValidationError('web 客户端必须使用 client_secret_basic 或 client_secret_post');
    }
    return explicit;
  }
  if (explicit !== undefined && explicit !== 'none') {
    throw new ClientValidationError('公共客户端必须使用 none 且不能使用 secret');
  }
  return 'none';
}

function normalizeName(value: unknown): string {
  if (typeof value !== 'string') {
    throw new ClientValidationError('客户端名称不能为空');
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || hasControlChar(trimmed)) {
    throw new ClientValidationError('客户端名称不能为空');
  }
  return trimmed;
}

function normalizeDescription(value: unknown): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'string') {
    throw new ClientValidationError('客户端描述格式不正确');
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function validateTtl(value: unknown, field: string): number | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0) {
    throw new ClientValidationError(`${field} 必须是正整数或留空`);
  }
  return value;
}

function generateOauthClientId(): string {
  return `app_${randomBytes(16).toString('base64url')}`;
}

function generateRawSecret(): string {
  return `sec_${randomBytes(32).toString('base64url')}`;
}

function fingerprintSecret(secret: string): string {
  return createHash('sha256').update(secret, 'utf8').digest('hex').slice(0, 16);
}

function arrayEquals(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function auditClientContext(client: {
  id: string;
  clientId: string;
  name: string;
}): { clientId: string; clientDbId: string; clientName: string } {
  return {
    clientId: client.clientId,
    clientDbId: client.id,
    clientName: client.name,
  };
}

export async function createClient(
  pool: Db,
  encryptionKey: Buffer,
  input: CreateClientInput,
  actor: AuditActor,
): Promise<{ client: ClientRecord; rawSecret: string | null }> {
  const name = normalizeName(input.name);
  const description = normalizeDescription(input.description);
  const clientType = validateClientType(input.clientType);
  const tokenEndpointAuthMethod = resolveTokenEndpointAuthMethod(
    clientType,
    input.tokenEndpointAuthMethod,
  );
  const redirectUris = validateRedirectUris(input.redirectUris);
  const allowedScopes = validateAllowedScopes(input.allowedScopes);
  const accessTokenTtlSeconds = validateTtl(
    input.accessTokenTtlSeconds,
    'accessTokenTtlSeconds',
  );
  const idTokenTtlSeconds = validateTtl(input.idTokenTtlSeconds, 'idTokenTtlSeconds');
  const oauthClientId = generateOauthClientId();
  const rawSecret = clientType === 'web' ? generateRawSecret() : null;
  const fingerprint = rawSecret === null ? null : fingerprintSecret(rawSecret);
  const secretCiphertext =
    rawSecret === null ? null : encryptSecret(encryptionKey, rawSecret);

  return runInTransaction(pool, async (client) => {
    const createdByAdminId = await resolveCreatedByAdminId(client, actor);
    const inserted = await client.query<ClientRow>(
      `INSERT INTO clients (
         id, client_id, name, description, client_type, token_endpoint_auth_method,
         redirect_uris, allowed_scopes, access_token_ttl_seconds, id_token_ttl_seconds,
         created_by_admin_id
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9, $10, $11)
       RETURNING ${CLIENT_COLUMNS}`,
      [
        randomUUID(),
        oauthClientId,
        name,
        description,
        clientType,
        tokenEndpointAuthMethod,
        JSON.stringify(redirectUris),
        JSON.stringify(allowedScopes),
        accessTokenTtlSeconds,
        idTokenTtlSeconds,
        createdByAdminId,
      ],
    );
    const row = inserted.rows[0];
    if (!row) {
      throw new Error('failed to create client');
    }
    const record = mapClientRow(row);

    if (secretCiphertext !== null && fingerprint !== null) {
      await client.query(
        `INSERT INTO client_secrets (id, client_id, secret_ciphertext, fingerprint, status)
         VALUES ($1, $2, $3, $4, 'active')`,
        [randomUUID(), record.id, secretCiphertext, fingerprint],
      );
    }

    await writeAudit(client, {
      eventType: 'client.created',
      result: 'success',
      actor,
      targetType: 'client',
      targetId: record.id,
      clientId: record.clientId,
      metadata: {
        ...auditClientContext(record),
        clientType: record.clientType,
        status: record.status,
        scopes: record.allowedScopes,
        redirectUris: record.redirectUris,
        ...(fingerprint !== null ? { fingerprint } : {}),
      },
    });

    return { client: record, rawSecret };
  });
}

export async function getClientByDbId(pool: Db, id: string): Promise<ClientRecord | null> {
  if (!isUuid(id)) {
    return null;
  }
  const result = await pool.query<ClientRow>(
    `SELECT ${CLIENT_COLUMNS} FROM clients WHERE id = $1`,
    [id],
  );
  const row = result.rows[0];
  return row ? mapClientRow(row) : null;
}

export async function getClientByOauthClientId(
  pool: Db,
  oauthClientId: string,
): Promise<ClientRecord | null> {
  const result = await pool.query<ClientRow>(
    `SELECT ${CLIENT_COLUMNS} FROM clients WHERE client_id = $1`,
    [oauthClientId],
  );
  const row = result.rows[0];
  return row ? mapClientRow(row) : null;
}

function escapeLike(value: string): string {
  return value.replace(/[!%_]/g, (char) => `!${char}`);
}

export async function listClients(
  pool: Db,
  filter: ClientListFilter = {},
): Promise<ClientRecord[]> {
  const conditions: string[] = [];
  const params: unknown[] = [];

  const addCondition = (clause: (placeholder: string) => string, value: unknown): void => {
    params.push(value);
    conditions.push(clause(`$${params.length}`));
  };

  if (filter.status !== undefined) {
    addCondition((placeholder) => `status = ${placeholder}`, filter.status);
  }
  const q = filter.q?.trim();
  if (q) {
    const pattern = `%${escapeLike(q.toLowerCase())}%`;
    addCondition(
      (placeholder) =>
        `(name ILIKE ${placeholder} ESCAPE '!' OR client_id ILIKE ${placeholder} ESCAPE '!')`,
      pattern,
    );
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const result = await pool.query<ClientRow>(
    `SELECT ${CLIENT_COLUMNS} FROM clients
      ${whereClause}
      ORDER BY created_at DESC, id DESC`,
    params,
  );
  return result.rows.map(mapClientRow);
}

export async function updateClient(
  pool: Db,
  id: string,
  patch: UpdateClientInput,
  actor: AuditActor,
): Promise<ClientRecord> {
  if (!isUuid(id)) {
    throw new ClientNotFoundError();
  }
  return runInTransaction(pool, async (client) => {
    const existingResult = await client.query<ClientRow>(
      `SELECT ${CLIENT_COLUMNS} FROM clients WHERE id = $1 FOR UPDATE`,
      [id],
    );
    const existingRow = existingResult.rows[0];
    if (!existingRow) {
      throw new ClientNotFoundError();
    }
    const existing = mapClientRow(existingRow);

    const name = patch.name !== undefined ? normalizeName(patch.name) : existing.name;
    const description =
      patch.description !== undefined
        ? normalizeDescription(patch.description)
        : existing.description;
    const tokenEndpointAuthMethod =
      patch.tokenEndpointAuthMethod !== undefined
        ? resolveTokenEndpointAuthMethod(existing.clientType, patch.tokenEndpointAuthMethod)
        : resolveTokenEndpointAuthMethod(existing.clientType, existing.tokenEndpointAuthMethod);
    const redirectUris =
      patch.redirectUris !== undefined
        ? validateRedirectUris(patch.redirectUris)
        : existing.redirectUris;
    const allowedScopes =
      patch.allowedScopes !== undefined
        ? validateAllowedScopes(patch.allowedScopes)
        : existing.allowedScopes;
    const accessTokenTtlSeconds =
      patch.accessTokenTtlSeconds !== undefined
        ? validateTtl(patch.accessTokenTtlSeconds, 'accessTokenTtlSeconds')
        : existing.accessTokenTtlSeconds;
    const idTokenTtlSeconds =
      patch.idTokenTtlSeconds !== undefined
        ? validateTtl(patch.idTokenTtlSeconds, 'idTokenTtlSeconds')
        : existing.idTokenTtlSeconds;

    const changedFields: string[] = [];
    if (name !== existing.name) changedFields.push('name');
    if (description !== existing.description) changedFields.push('description');
    if (tokenEndpointAuthMethod !== existing.tokenEndpointAuthMethod) {
      changedFields.push('tokenEndpointAuthMethod');
    }
    if (!arrayEquals(redirectUris, existing.redirectUris)) {
      changedFields.push('redirectUris');
    }
    if (!arrayEquals(allowedScopes, existing.allowedScopes)) {
      changedFields.push('allowedScopes');
    }
    if (accessTokenTtlSeconds !== existing.accessTokenTtlSeconds) {
      changedFields.push('accessTokenTtlSeconds');
    }
    if (idTokenTtlSeconds !== existing.idTokenTtlSeconds) {
      changedFields.push('idTokenTtlSeconds');
    }

    const updatedResult = await client.query<ClientRow>(
      `UPDATE clients
          SET name = $2,
              description = $3,
              token_endpoint_auth_method = $4,
              redirect_uris = $5::jsonb,
              allowed_scopes = $6::jsonb,
              access_token_ttl_seconds = $7,
              id_token_ttl_seconds = $8,
              updated_at = now()
        WHERE id = $1
        RETURNING ${CLIENT_COLUMNS}`,
      [
        id,
        name,
        description,
        tokenEndpointAuthMethod,
        JSON.stringify(redirectUris),
        JSON.stringify(allowedScopes),
        accessTokenTtlSeconds,
        idTokenTtlSeconds,
      ],
    );
    const updatedRow = updatedResult.rows[0];
    if (!updatedRow) {
      throw new ClientNotFoundError();
    }
    const updated = mapClientRow(updatedRow);

    await writeAudit(client, {
      eventType: 'client.updated',
      result: 'success',
      actor,
      targetType: 'client',
      targetId: updated.id,
      clientId: updated.clientId,
      metadata: {
        ...auditClientContext(updated),
        changedFields,
        scopes: updated.allowedScopes,
        redirectUris: updated.redirectUris,
      },
    });
    return updated;
  });
}

export async function rotateClientSecret(
  pool: Db,
  encryptionKey: Buffer,
  id: string,
  actor: AuditActor,
): Promise<{ rawSecret: string; fingerprint: string }> {
  if (!isUuid(id)) {
    throw new ClientNotFoundError();
  }
  const rawSecret = generateRawSecret();
  const fingerprint = fingerprintSecret(rawSecret);
  const secretCiphertext = encryptSecret(encryptionKey, rawSecret);

  return runInTransaction(pool, async (client) => {
    const existingResult = await client.query<ClientRow>(
      `SELECT ${CLIENT_COLUMNS} FROM clients WHERE id = $1 FOR UPDATE`,
      [id],
    );
    const existingRow = existingResult.rows[0];
    if (!existingRow) {
      throw new ClientNotFoundError();
    }
    if (existingRow.client_type !== 'web') {
      throw new ClientStateError('公共客户端不支持 secret 轮换');
    }

    await client.query(
      `UPDATE client_secrets
          SET status = 'revoked', revoked_at = now()
        WHERE client_id = $1 AND status = 'active'`,
      [id],
    );
    await client.query(
      `INSERT INTO client_secrets (id, client_id, secret_ciphertext, fingerprint, status)
       VALUES ($1, $2, $3, $4, 'active')`,
      [randomUUID(), id, secretCiphertext, fingerprint],
    );
    await client.query('UPDATE clients SET updated_at = now() WHERE id = $1', [id]);

    await writeAudit(client, {
      eventType: 'client.secret_rotated',
      result: 'success',
      actor,
      targetType: 'client',
      targetId: existingRow.id,
      clientId: existingRow.client_id,
      metadata: {
        clientId: existingRow.client_id,
        clientDbId: existingRow.id,
        clientName: existingRow.name,
        fingerprint,
      },
    });

    return { rawSecret, fingerprint };
  });
}

export async function setClientStatus(
  pool: Db,
  id: string,
  status: ClientStatus,
  actor: AuditActor,
): Promise<ClientRecord> {
  if (!CLIENT_STATUSES.includes(status)) {
    throw new ClientValidationError('客户端状态不合法');
  }
  if (!isUuid(id)) {
    throw new ClientNotFoundError();
  }
  return runInTransaction(pool, async (client) => {
    const existingResult = await client.query<ClientRow>(
      `SELECT ${CLIENT_COLUMNS} FROM clients WHERE id = $1 FOR UPDATE`,
      [id],
    );
    const existingRow = existingResult.rows[0];
    if (!existingRow) {
      throw new ClientNotFoundError();
    }

    const updatedResult = await client.query<ClientRow>(
      `UPDATE clients
          SET status = $2, updated_at = now()
        WHERE id = $1
        RETURNING ${CLIENT_COLUMNS}`,
      [id, status],
    );
    const updatedRow = updatedResult.rows[0];
    if (!updatedRow) {
      throw new ClientNotFoundError();
    }
    const updated = mapClientRow(updatedRow);

    await writeAudit(client, {
      eventType: 'client.status_changed',
      result: 'success',
      actor,
      targetType: 'client',
      targetId: updated.id,
      clientId: updated.clientId,
      metadata: {
        ...auditClientContext(updated),
        status: updated.status,
        from: existingRow.status,
        to: updated.status,
        changedFields: ['status'],
      },
    });
    return updated;
  });
}

export async function deleteClient(pool: Db, id: string, actor: AuditActor): Promise<void> {
  if (!isUuid(id)) {
    throw new ClientNotFoundError();
  }
  await runInTransaction(pool, async (client) => {
    const existingResult = await client.query<ClientRow>(
      `SELECT ${CLIENT_COLUMNS} FROM clients WHERE id = $1 FOR UPDATE`,
      [id],
    );
    const existingRow = existingResult.rows[0];
    if (!existingRow) {
      throw new ClientNotFoundError();
    }
    // ON DELETE CASCADE removes client_secrets and application_assignments.
    await client.query('DELETE FROM clients WHERE id = $1', [id]);
    await writeAudit(client, {
      eventType: 'client.deleted',
      result: 'success',
      actor,
      targetType: 'client',
      targetId: existingRow.id,
      clientId: existingRow.client_id,
      metadata: {
        clientId: existingRow.client_id,
        clientDbId: existingRow.id,
        clientName: existingRow.name,
        status: existingRow.status,
      },
    });
  });
}

export async function loadProviderClient(
  pool: Db,
  encryptionKey: Buffer,
  oauthClientId: string,
): Promise<ProviderClientLoad | undefined> {
  const result = await pool.query<ProviderClientRow>(
    `SELECT c.id, c.client_id, c.name, c.description, c.client_type,
            c.token_endpoint_auth_method, c.redirect_uris, c.allowed_scopes,
            c.access_token_ttl_seconds, c.id_token_ttl_seconds, c.status,
            c.created_at, c.updated_at, s.secret_ciphertext
       FROM clients c
       LEFT JOIN client_secrets s
         ON s.client_id = c.id AND s.status = 'active'
      WHERE c.client_id = $1 AND c.status = 'active'
      LIMIT 1`,
    [oauthClientId],
  );
  const row = result.rows[0];
  if (!row) {
    return undefined;
  }
  const client = mapClientRow(row);

  let clientSecret: string | undefined;
  let tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  if (client.clientType === 'web') {
    if (row.secret_ciphertext === null) {
      // A confidential client without an active secret cannot authenticate. Present it as
      // unknown to oidc-provider (invalid_client) instead of leaking a raw Error as 500.
      return undefined;
    }
    clientSecret = decryptSecret(encryptionKey, row.secret_ciphertext);
    tokenEndpointAuthMethod =
      client.tokenEndpointAuthMethod === 'client_secret_post'
        ? 'client_secret_post'
        : 'client_secret_basic';
  } else {
    tokenEndpointAuthMethod = 'none';
  }

  const metadata: ClientMetadata = {
    client_id: client.clientId,
    client_name: client.name,
    application_type: client.clientType === 'native' ? 'native' : 'web',
    token_endpoint_auth_method: tokenEndpointAuthMethod,
    ...(clientSecret !== undefined ? { client_secret: clientSecret } : {}),
    redirect_uris: client.redirectUris,
    grant_types: ['authorization_code'],
    response_types: ['code'],
    scope: client.allowedScopes.join(' '),
    id_token_signed_response_alg: 'RS256',
    require_auth_time: true,
  };

  return {
    metadata,
    accessTokenTtlSeconds: client.accessTokenTtlSeconds,
    idTokenTtlSeconds: client.idTokenTtlSeconds,
  };
}
