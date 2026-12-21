import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import {
  listAudit,
  sanitizeMetadata,
  type AuditActorType,
  type AuditEvent,
  type AuditResult,
} from '../audit/service.js';
import {
  createAdminContext,
  pathToken,
  queryString,
  renderAdminError,
  renderAdminPage,
  type AdminRouteDeps,
} from './views.js';

const PAGE_SIZE = 50;
const LIST_ERROR = '请求无效，请检查筛选条件。';
const NOT_FOUND_ERROR = '审计事件不存在或已被移除。';

function rawField(request: Parameters<typeof queryString>[0], name: string): string | undefined {
  const value = queryString(request, name);
  return value === '' ? undefined : value;
}

const optionalText = z
  .string()
  .trim()
  .max(200)
  .optional()
  .transform((value) => (value === undefined || value.length === 0 ? undefined : value));

const LOCAL_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?$/;

// Accept both full ISO timestamps and the value produced by <input type="datetime-local">.
const dateFilter = z
  .string()
  .max(40)
  .refine(
    (value) =>
      (z.string().datetime().safeParse(value).success || LOCAL_DATETIME.test(value)) &&
      !Number.isNaN(new Date(value).getTime()),
    'invalid datetime',
  );

const filterSchema = z.object({
  eventType: optionalText,
  result: z.enum(['success', 'failure', 'denied']).optional(),
  actorId: optionalText,
  targetId: optionalText,
  clientId: optionalText,
  from: dateFilter.optional(),
  to: dateFilter.optional(),
  page: z.number().int().min(1).max(100_000).optional().default(1),
});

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

async function getAuditEventById(pool: Pool, id: number): Promise<AuditEvent | null> {
  const result = await pool.query<AuditRow>(
    `SELECT id, organization_id, occurred_at, event_type, result, actor_type, actor_id,
            target_type, target_id, client_id, ip, user_agent, request_id, metadata
       FROM audit_events
      WHERE id = $1`,
    [id],
  );
  const row = result.rows[0];
  if (!row) {
    return null;
  }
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

function buildFilterQuery(filter: z.infer<typeof filterSchema>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filter)) {
    if (key === 'page' || value === undefined || value === '') {
      continue;
    }
    params.set(key, String(value));
  }
  return params.toString();
}

/** Read-only admin console for append-only audit events and their sanitized metadata. */
export function registerAdminAuditRoutes(app: FastifyInstance, deps: AdminRouteDeps): void {
  const ctx = createAdminContext(deps);

  app.get('/admin/audit', async (request, reply) => {
    const rawPage = queryString(request, 'page');
    const parsed = filterSchema.safeParse({
      eventType: rawField(request, 'eventType'),
      result: rawField(request, 'result'),
      actorId: rawField(request, 'actorId'),
      targetId: rawField(request, 'targetId'),
      clientId: rawField(request, 'clientId'),
      from: rawField(request, 'from'),
      to: rawField(request, 'to'),
      page: rawPage === '' ? undefined : Number(rawPage),
    });
    if (!parsed.success) {
      return renderAdminError(ctx, request, reply, 400, LIST_ERROR);
    }
    const filter = parsed.data;
    const { items, total } = await listAudit(ctx.pool, {
      eventType: filter.eventType,
      result: filter.result,
      actorId: filter.actorId,
      targetId: filter.targetId,
      clientId: filter.clientId,
      from: filter.from === undefined ? undefined : new Date(filter.from),
      to: filter.to === undefined ? undefined : new Date(filter.to),
      limit: PAGE_SIZE,
      offset: (filter.page - 1) * PAGE_SIZE,
    });

    return renderAdminPage(ctx, request, reply, 'admin/audit.ejs', {
      title: '审计日志',
      items: items.map((event) => ({
        id: event.id,
        occurredAt: event.occurredAt.toISOString(),
        eventType: event.eventType,
        result: event.result,
        actorType: event.actorType,
        actorId: event.actorId,
        targetType: event.targetType,
        targetId: event.targetId,
        clientId: event.clientId,
        ip: event.ip,
      })),
      total,
      page: filter.page,
      totalPages: Math.max(1, Math.ceil(total / PAGE_SIZE)),
      pageSize: PAGE_SIZE,
      filterQuery: buildFilterQuery(filter),
      filters: filter,
    });
  });

  app.get('/admin/audit/:id', async (request, reply) => {
    const parsed = z
      .string()
      .regex(/^\d+$/)
      .safeParse(pathToken(request, 'id'));
    if (!parsed.success) {
      return renderAdminError(ctx, request, reply, 400, LIST_ERROR);
    }
    const event = await getAuditEventById(ctx.pool, Number(parsed.data));
    if (event === null) {
      return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
    }

    return renderAdminPage(ctx, request, reply, 'admin/audit-detail.ejs', {
      title: '审计事件详情',
      event: {
        id: event.id,
        occurredAt: event.occurredAt.toISOString(),
        eventType: event.eventType,
        result: event.result,
        actorType: event.actorType,
        actorId: event.actorId,
        targetType: event.targetType,
        targetId: event.targetId,
        clientId: event.clientId,
        ip: event.ip,
        userAgent: event.userAgent,
        requestId: event.requestId,
        metadataJson: JSON.stringify(event.metadata, null, 2),
      },
    });
  });
}
