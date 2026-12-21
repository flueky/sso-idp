import type { Db } from '../../db/pool.js';

export type AuditActorType = 'user' | 'admin' | 'system' | 'anonymous';
export type AuditResult = 'success' | 'failure' | 'denied';

export interface AuditActor {
  type: AuditActorType;
  id?: string | null;
  ip?: string | null;
  userAgent?: string | null;
  requestId?: string | null;
}

export interface AuditInput {
  eventType: string;
  result: AuditResult;
  actor: AuditActor;
  targetType?: string | null;
  targetId?: string | null;
  clientId?: string | null;
  metadata?: Record<string, unknown> | null;
}

export interface AuditEvent {
  id: number;
  organizationId: string;
  occurredAt: Date;
  eventType: string;
  result: AuditResult;
  actorType: AuditActorType;
  actorId: string | null;
  targetType: string | null;
  targetId: string | null;
  clientId: string | null;
  ip: string | null;
  userAgent: string | null;
  requestId: string | null;
  metadata: Record<string, unknown>;
}

export interface AuditQuery {
  eventType?: string;
  result?: AuditResult;
  actorId?: string;
  targetId?: string;
  clientId?: string;
  from?: Date | string;
  to?: Date | string;
  limit?: number;
  offset?: number;
}

export interface AuditListResult {
  items: AuditEvent[];
  total: number;
}

const SENSITIVE_KEY_PATTERN = /password|secret|token|cookie|authorization|assertion|code/i;

const ALLOWED_METADATA_KEYS = new Set([
  'reason',
  'targetLabel',
  'clientId',
  'client_id',
  'count',
  'purpose',
  'fingerprint',
  'email',
  'emailMasked',
  'email_masked',
  'displayName',
  'name',
  'groupName',
  'clientName',
  'clientType',
  'status',
  'role',
  'subjectType',
  'subjectId',
  'userId',
  'user_id',
  'adminId',
  'admin_id',
  'clientDbId',
  'groupId',
  'group_id',
  'sessionId',
  'session_id',
  'kid',
  'keyId',
  'key_id',
  'newKid',
  'new_kid',
  'alg',
  'changedKeys',
  'changedFields',
  'settingKeys',
  'changes',
  'details',
  'changed',
  'updated',
  'keys',
  'fields',
  'field',
  'oldValue',
  'newValue',
  'from',
  'to',
  'version',
  'retentionSeconds',
  'expiresAt',
  'createdAt',
  'scopes',
  'redirectUris',
  'target_id',
]);

const MAX_METADATA_DEPTH = 5;

function sanitizeValue(value: unknown, depth: number): unknown {
  if (value === null) return null;
  if (typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) {
    if (depth > MAX_METADATA_DEPTH) return undefined;
    const items: unknown[] = [];
    for (const item of value) {
      const sanitized = sanitizeValue(item, depth + 1);
      if (sanitized !== undefined) items.push(sanitized);
    }
    return items;
  }
  if (typeof value === 'object') {
    if (depth > MAX_METADATA_DEPTH) return undefined;
    const proto = Object.getPrototypeOf(value) as unknown;
    if (proto !== Object.prototype && proto !== null) return undefined;
    return sanitizeObject(value as Record<string, unknown>, depth + 1);
  }
  return undefined;
}

function sanitizeObject(input: Record<string, unknown>, depth: number): Record<string, unknown> {
  if (depth > MAX_METADATA_DEPTH) return {};
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (SENSITIVE_KEY_PATTERN.test(key)) continue;
    if (!ALLOWED_METADATA_KEYS.has(key)) continue;
    const sanitized = sanitizeValue(value, depth);
    if (sanitized !== undefined) {
      result[key] = sanitized;
    }
  }
  return result;
}

/**
 * Whitelist-based audit metadata sanitizer. Only known business identifier fields are kept,
 * keys matching sensitive patterns are always removed, and values are restricted to JSON-safe
 * primitives, arrays, and nested plain objects up to a bounded depth.
 */
export function sanitizeMetadata(input: unknown): Record<string, unknown> {
  if (input === null || input === undefined || typeof input !== 'object' || Array.isArray(input)) {
    return {};
  }
  const proto = Object.getPrototypeOf(input) as unknown;
  if (proto !== Object.prototype && proto !== null) {
    return {};
  }
  return sanitizeObject(input as Record<string, unknown>, 0);
}

export async function writeAudit(db: Db, event: AuditInput): Promise<void> {
  const metadata = sanitizeMetadata(event.metadata);
  await db.query(
    `INSERT INTO audit_events
       (event_type, result, actor_type, actor_id, target_type, target_id, client_id,
        ip, user_agent, request_id, metadata)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb)`,
    [
      event.eventType,
      event.result,
      event.actor.type,
      event.actor.id ?? null,
      event.targetType ?? null,
      event.targetId ?? null,
      event.clientId ?? null,
      event.actor.ip ?? null,
      event.actor.userAgent ?? null,
      event.actor.requestId ?? null,
      JSON.stringify(metadata),
    ],
  );
}

interface AuditRow {
  id: string | number;
  organization_id: string;
  occurred_at: Date | string;
  event_type: string;
  result: AuditResult;
  actor_type: AuditActorType;
  actor_id: string | null;
  target_type: string | null;
  target_id: string | null;
  client_id: string | null;
  ip: string | null;
  user_agent: string | null;
  request_id: string | null;
  metadata: unknown;
}

function mapAuditRow(row: AuditRow): AuditEvent {
  return {
    id: Number(row.id),
    organizationId: row.organization_id,
    occurredAt: row.occurred_at instanceof Date ? row.occurred_at : new Date(row.occurred_at),
    eventType: row.event_type,
    result: row.result,
    actorType: row.actor_type,
    actorId: row.actor_id,
    targetType: row.target_type,
    targetId: row.target_id,
    clientId: row.client_id,
    ip: row.ip,
    userAgent: row.user_agent,
    requestId: row.request_id,
    metadata: sanitizeMetadata(row.metadata),
  };
}

function hasFilterValue(value: string | undefined): value is string {
  return typeof value === 'string' && value.length > 0;
}

export async function listAudit(db: Db, query: AuditQuery = {}): Promise<AuditListResult> {
  const conditions: string[] = [];
  const params: unknown[] = [];

  const addCondition = (clause: (placeholder: string) => string, value: unknown): void => {
    params.push(value);
    conditions.push(clause(`$${params.length}`));
  };

  if (hasFilterValue(query.eventType)) {
    addCondition((placeholder) => `event_type = ${placeholder}`, query.eventType);
  }
  if (hasFilterValue(query.result)) {
    addCondition((placeholder) => `result = ${placeholder}`, query.result);
  }
  if (hasFilterValue(query.actorId)) {
    addCondition((placeholder) => `actor_id = ${placeholder}`, query.actorId);
  }
  if (hasFilterValue(query.targetId)) {
    addCondition((placeholder) => `target_id = ${placeholder}`, query.targetId);
  }
  if (hasFilterValue(query.clientId)) {
    addCondition((placeholder) => `client_id = ${placeholder}`, query.clientId);
  }
  if (query.from !== undefined && query.from !== null && query.from !== '') {
    addCondition((placeholder) => `occurred_at >= ${placeholder}`, query.from);
  }
  if (query.to !== undefined && query.to !== null && query.to !== '') {
    addCondition((placeholder) => `occurred_at <= ${placeholder}`, query.to);
  }

  const requestedLimit = query.limit ?? 50;
  const limit = Number.isFinite(requestedLimit)
    ? Math.min(200, Math.max(1, Math.trunc(requestedLimit)))
    : 50;
  const requestedOffset = query.offset ?? 0;
  const offset = Number.isFinite(requestedOffset) ? Math.max(0, Math.trunc(requestedOffset)) : 0;

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';

  const countResult = await db.query<{ total: number }>(
    `SELECT count(*)::int AS total FROM audit_events ${whereClause}`,
    params,
  );
  const total = Number(countResult.rows[0]?.total ?? 0);

  const limitPlaceholder = `$${params.length + 1}`;
  const offsetPlaceholder = `$${params.length + 2}`;
  const rowsResult = await db.query<AuditRow>(
    `SELECT id, organization_id, occurred_at, event_type, result, actor_type, actor_id,
            target_type, target_id, client_id, ip, user_agent, request_id, metadata
       FROM audit_events
       ${whereClause}
      ORDER BY occurred_at DESC, id DESC
      LIMIT ${limitPlaceholder} OFFSET ${offsetPlaceholder}`,
    [...params, limit, offset],
  );

  return {
    items: rowsResult.rows.map(mapAuditRow),
    total,
  };
}
