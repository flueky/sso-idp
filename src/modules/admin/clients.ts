import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import {
  UserNotFoundError,
  listUsers,
} from '../accounts/users.js';
import {
  AccessValidationError,
  listClientAssignments,
  setClientAssignments,
  type AssignmentInput,
} from '../access/service.js';
import {
  ClientNotFoundError,
  ClientStateError,
  ClientValidationError,
  createClient,
  deleteClient,
  getClientByDbId,
  listClients,
  rotateClientSecret,
  setClientStatus,
  updateClient,
  type ClientRecord,
  type ClientStatus,
  type Scope,
} from '../clients/service.js';
import { GroupNotFoundError, listGroups } from '../groups/service.js';
import type { OidcRuntime } from '../oidc/provider.js';
import {
  adminActor,
  bodyFields,
  createAdminContext,
  pathToken,
  preparePage,
  queryString,
  renderAdminError,
  renderAdminPage,
  stringField,
  type AdminRouteDeps,
} from './views.js';

export interface AdminClientRouteDeps extends AdminRouteDeps {
  encryptionKey: Buffer;
  runtime: OidcRuntime;
}

const VALIDATION_ERROR = '客户端配置不合法，请检查后重试。';
const NOT_FOUND_ERROR = '客户端不存在。';
const STATE_ERROR = '当前客户端状态不允许该操作。';
const ASSIGNMENT_ERROR = '访问分配不合法，请检查后重试。';
const ASSIGNMENT_TARGET_ERROR = '分配目标不存在。';
const CONFIRM_ROTATE_ERROR = '请输入 ROTATE 以确认轮换 secret。';
const CONFIRM_DELETE_ERROR = '请输入 DELETE 以确认删除。';
const CLIENT_STATUSES: readonly ClientStatus[] = ['active', 'disabled'];

const clientFormSchema = z.object({
  name: z.string().trim().min(1),
  description: z.string().optional().default(''),
  clientType: z.enum(['web', 'spa', 'native']),
  tokenEndpointAuthMethod: z
    .enum(['client_secret_basic', 'client_secret_post', 'none'])
    .optional(),
  redirectUris: z.string().trim().min(1),
  scopes: z.string().trim().min(1),
  accessTokenTtlSeconds: z.string().optional(),
  idTokenTtlSeconds: z.string().optional(),
});

type ClientForm = z.infer<typeof clientFormSchema>;

/** Splits a textarea / comma-separated form value into a trimmed list without empty entries. */
function splitList(value: string): string[] {
  return value
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function ttlFromForm(value: string | undefined): number | null {
  if (value === undefined || value.trim() === '') return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? Math.trunc(parsed) : Number.NaN;
}

function parseAssignments(value: string | undefined): AssignmentInput[] {
  if (value === undefined || value.trim() === '') return [];
  return splitList(value).map((entry) => {
    if (entry === 'all') return { subjectType: 'all' };
    const separator = entry.indexOf(':');
    const kind = separator === -1 ? '' : entry.slice(0, separator);
    const id = separator === -1 ? '' : entry.slice(separator + 1);
    if (kind === 'group' && id.length > 0) return { subjectType: 'group', groupId: id };
    if (kind === 'user' && id.length > 0) return { subjectType: 'user', userId: id };
    throw new AccessValidationError();
  });
}

/** Explicit projection: never pass secret ciphertext or other sensitive columns to a view. */
async function safeClient(pool: AdminClientRouteDeps['pool'], client: ClientRecord) {
  const secret = await pool.query<{ fingerprint: string }>(
    `SELECT fingerprint FROM client_secrets
      WHERE client_id = $1 AND status = 'active' LIMIT 1`,
    [client.id],
  );
  return {
    id: client.id,
    clientId: client.clientId,
    name: client.name,
    description: client.description,
    clientType: client.clientType,
    tokenEndpointAuthMethod: client.tokenEndpointAuthMethod,
    redirectUris: client.redirectUris,
    allowedScopes: client.allowedScopes,
    accessTokenTtlSeconds: client.accessTokenTtlSeconds,
    idTokenTtlSeconds: client.idTokenTtlSeconds,
    status: client.status,
    createdAt: client.createdAt.toISOString(),
    updatedAt: client.updatedAt.toISOString(),
    fingerprint: secret.rows[0]?.fingerprint ?? null,
  };
}

function clientErrorStatus(error: unknown): { status: number; message: string } | null {
  if (error instanceof ClientNotFoundError) return { status: 404, message: NOT_FOUND_ERROR };
  if (error instanceof ClientValidationError || error instanceof z.ZodError) {
    return { status: 400, message: VALIDATION_ERROR };
  }
  if (error instanceof ClientStateError) return { status: 400, message: STATE_ERROR };
  if (error instanceof AccessValidationError) return { status: 400, message: ASSIGNMENT_ERROR };
  if (error instanceof GroupNotFoundError || error instanceof UserNotFoundError) {
    return { status: 400, message: ASSIGNMENT_TARGET_ERROR };
  }
  return null;
}

/**
 * Admin console client registration, metadata editing, secret rotation, assignment, and deletion.
 * All mutations are POSTs guarded by CSRF; one-time secrets are rendered with no-store headers.
 */
export function registerAdminClientRoutes(app: FastifyInstance, deps: AdminClientRouteDeps): void {
  const ctx = createAdminContext(deps);
  const { encryptionKey, runtime } = deps;

  const renderList = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: Record<string, unknown> = {},
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/clients.ejs', {
      title: '客户端管理',
      ...options,
    });

  const renderNew = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: Record<string, unknown>,
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/client-new.ejs', {
      title: '客户端',
      ...options,
    });

  const renderDetail = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: Record<string, unknown>,
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/client-detail.ejs', {
      title: '客户端详情',
      ...options,
    });

  const respondWithError = (
    request: FastifyRequest,
    reply: FastifyReply,
    error: unknown,
  ): FastifyReply | null => {
    const mapped = clientErrorStatus(error);
    return mapped === null
      ? null
      : renderAdminError(ctx, request, reply, mapped.status, mapped.message);
  };

  const renderExistingDetail = async (
    request: FastifyRequest,
    reply: FastifyReply,
    id: string,
    options: Record<string, unknown> = {},
  ): Promise<FastifyReply> => {
    const client = await getClientByDbId(ctx.pool, id);
    if (client === null) {
      return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
    }
    const assignments = await listClientAssignments(ctx.pool, client.id);
    const assignedGroups = new Set(
      assignments.filter((item) => item.subjectType === 'group').map((item) => item.subjectId),
    );
    const assignedUsers = new Set(
      assignments.filter((item) => item.subjectType === 'user').map((item) => item.subjectId),
    );
    const groups = await listGroups(ctx.pool);
    const users = await listUsers(ctx.pool, { pageSize: 200 });
    return renderDetail(request, reply, {
      mode: 'detail',
      client: await safeClient(ctx.pool, client),
      assignments,
      groupCandidates: groups
        .filter((group) => !assignedGroups.has(group.id))
        .map((group) => ({ id: group.id, name: group.name })),
      userCandidates: users.items
        .filter((user) => !assignedUsers.has(user.id))
        .map((user) => ({ id: user.id, email: user.email, displayName: user.displayName })),
      hasAllAssignment: assignments.some((item) => item.subjectType === 'all'),
      rawSecret: null,
      ...options,
    });
  };

  const parseForm = (request: FastifyRequest): ClientForm =>
    clientFormSchema.parse({
      name: stringField(bodyFields(request), 'name'),
      description: stringField(bodyFields(request), 'description'),
      clientType: stringField(bodyFields(request), 'clientType'),
      tokenEndpointAuthMethod:
        stringField(bodyFields(request), 'tokenEndpointAuthMethod') || undefined,
      redirectUris: stringField(bodyFields(request), 'redirectUris'),
      scopes: stringField(bodyFields(request), 'scopes'),
      accessTokenTtlSeconds: stringField(bodyFields(request), 'accessTokenTtlSeconds'),
      idTokenTtlSeconds: stringField(bodyFields(request), 'idTokenTtlSeconds'),
    });

  const redirectToDetail = (reply: FastifyReply, id: string): FastifyReply => {
    preparePage(reply);
    return reply.code(303).header('location', `/admin/clients/${id}`).send();
  };

  app.get('/admin/clients', async (request, reply) => {
    const q = queryString(request, 'q');
    const statusParam = queryString(request, 'status');
    const status = CLIENT_STATUSES.includes(statusParam as ClientStatus)
      ? (statusParam as ClientStatus)
      : undefined;
    const clients = await listClients(ctx.pool, { q, status });
    return renderList(request, reply, {
      items: await Promise.all(clients.map((client) => safeClient(ctx.pool, client))),
      q,
      statusFilter: status ?? '',
    });
  });

  app.get('/admin/clients/new', async (request, reply) => {
    return renderNew(request, reply, { mode: 'new', client: null, rawSecret: null });
  });

  app.post('/admin/clients', async (request, reply) => {
    try {
      const form = parseForm(request);
      const created = await createClient(
        ctx.pool,
        encryptionKey,
        {
          name: form.name,
          description: form.description,
          clientType: form.clientType,
          tokenEndpointAuthMethod: form.tokenEndpointAuthMethod,
          redirectUris: splitList(form.redirectUris),
          allowedScopes: splitList(form.scopes) as Scope[],
          accessTokenTtlSeconds: ttlFromForm(form.accessTokenTtlSeconds),
          idTokenTtlSeconds: ttlFromForm(form.idTokenTtlSeconds),
        },
        adminActor(request.adminSession!, request),
      );
      return renderNew(request, reply, {
        mode: 'created',
        client: await safeClient(ctx.pool, created.client),
        rawSecret: created.rawSecret,
        notice: '客户端已创建。请立即复制下方 secret，离开此页面后无法再次查看。',
      });
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.get('/admin/clients/:id', async (request, reply) => {
    return renderExistingDetail(request, reply, pathToken(request, 'id'));
  });

  app.post('/admin/clients/:id', async (request, reply) => {
    const id = pathToken(request, 'id');
    try {
      const form = parseForm(request);
      const updated = await updateClient(
        ctx.pool,
        id,
        {
          name: form.name,
          description: form.description,
          tokenEndpointAuthMethod: form.tokenEndpointAuthMethod,
          redirectUris: splitList(form.redirectUris),
          allowedScopes: splitList(form.scopes) as Scope[],
          accessTokenTtlSeconds: ttlFromForm(form.accessTokenTtlSeconds),
          idTokenTtlSeconds: ttlFromForm(form.idTokenTtlSeconds),
        },
        adminActor(request.adminSession!, request),
      );
      runtime.invalidateClient(updated.clientId);
      return redirectToDetail(reply, id);
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.post('/admin/clients/:id/status', async (request, reply) => {
    const id = pathToken(request, 'id');
    const status = stringField(bodyFields(request), 'status');
    if (!CLIENT_STATUSES.includes(status as ClientStatus)) {
      return renderAdminError(ctx, request, reply, 400, VALIDATION_ERROR);
    }
    try {
      const updated = await setClientStatus(
        ctx.pool,
        id,
        status as ClientStatus,
        adminActor(request.adminSession!, request),
      );
      runtime.invalidateClient(updated.clientId);
      return redirectToDetail(reply, id);
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.get('/admin/clients/:id/rotate-secret', async (request, reply) => {
    const id = pathToken(request, 'id');
    const client = await getClientByDbId(ctx.pool, id);
    if (client === null) {
      return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
    }
    return renderAdminPage(ctx, request, reply, 'admin/confirm.ejs', {
      title: '轮换客户端 secret',
      message: `即将轮换客户端 ${client.name} 的 secret，旧 secret 会立即失效。`,
      formAction: `/admin/clients/${id}/rotate-secret`,
      backHref: `/admin/clients/${id}`,
      confirmValue: 'ROTATE',
      confirmLabel: '确认轮换',
    });
  });

  app.post('/admin/clients/:id/rotate-secret', async (request, reply) => {
    const id = pathToken(request, 'id');
    if (stringField(bodyFields(request), 'confirm') !== 'ROTATE') {
      return renderAdminError(ctx, request, reply, 400, CONFIRM_ROTATE_ERROR);
    }
    try {
      const client = await getClientByDbId(ctx.pool, id);
      if (client === null) {
        return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
      }
      const rotated = await rotateClientSecret(
        ctx.pool,
        encryptionKey,
        id,
        adminActor(request.adminSession!, request),
      );
      runtime.invalidateClient(client.clientId);
      return renderExistingDetail(request, reply, id, {
        mode: 'rotated',
        rawSecret: rotated.rawSecret,
        notice: 'Secret 已轮换。请立即复制下方新 secret，离开此页面后无法再次查看。',
      });
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.get('/admin/clients/:id/delete', async (request, reply) => {
    const id = pathToken(request, 'id');
    const client = await getClientByDbId(ctx.pool, id);
    if (client === null) {
      return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
    }
    return renderAdminPage(ctx, request, reply, 'admin/confirm.ejs', {
      title: '删除客户端',
      message: `即将删除客户端 ${client.name}，其 secret、访问分配与会话关联会一并清除。`,
      formAction: `/admin/clients/${id}/delete`,
      backHref: `/admin/clients/${id}`,
      confirmValue: 'DELETE',
      confirmLabel: '确认删除',
    });
  });

  app.post('/admin/clients/:id/delete', async (request, reply) => {
    const id = pathToken(request, 'id');
    if (stringField(bodyFields(request), 'confirm') !== 'DELETE') {
      return renderAdminError(ctx, request, reply, 400, CONFIRM_DELETE_ERROR);
    }
    try {
      const client = await getClientByDbId(ctx.pool, id);
      if (client === null) {
        return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
      }
      await deleteClient(ctx.pool, id, adminActor(request.adminSession!, request));
      runtime.invalidateClient(client.clientId);
      preparePage(reply);
      return reply.code(303).header('location', '/admin/clients').send();
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.post('/admin/clients/:id/assignments', async (request, reply) => {
    const id = pathToken(request, 'id');
    try {
      const raw = bodyFields(request).assignments;
      const value = typeof raw === 'string' ? raw : Array.isArray(raw) ? raw.join(',') : '';
      await setClientAssignments(
        ctx.pool,
        id,
        parseAssignments(value),
        adminActor(request.adminSession!, request),
      );
      return redirectToDetail(reply, id);
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });
}
