import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  EmailConflictError,
  getUserById,
  InvalidEmailError,
  issueUserActivationToken,
  issueUserPasswordResetToken,
  listUsers,
  createUser,
  setUserStatus,
  softDeleteUser,
  unlockUser,
  updateUserProfile,
  UserNotFoundError,
  UserStateError,
  type User,
  type UserStatus,
} from '../accounts/users.js';
import { revokeUserSessions } from '../sessions/user-sessions.js';
import { buildActivationUrl, buildUserResetUrl } from '../web/urls.js';
import {
  adminActor,
  bodyFields,
  createAdminContext,
  pathToken,
  queryString,
  renderAdminError,
  renderAdminPage,
  stringField,
  type AdminRouteDeps,
} from './views.js';

const LIST_ERROR = '请求无效，请检查筛选条件。';
const EMAIL_ERROR = '邮箱格式不正确或已被使用。';
const NOT_FOUND_ERROR = '用户不存在。';
const STATE_ERROR = '当前用户状态不允许该操作。';
const CONFIRM_ERROR = '请输入 DELETE 以确认删除。';
const STATUSES: UserStatus[] = [
  'pending_activation',
  'active',
  'disabled',
  'locked',
];

/** Explicit projection: never pass `passwordHash` (or any other sensitive column) to a view. */
function safeUser(user: User) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    status: user.status,
    emailVerified: user.emailVerified,
    failedLoginCount: user.failedLoginCount,
    lastLoginAt: user.lastLoginAt === null ? null : user.lastLoginAt.toISOString(),
    lockedUntil: user.lockedUntil === null ? null : user.lockedUntil.toISOString(),
    createdAt: user.createdAt.toISOString(),
  };
}

function isUserInputError(error: unknown): boolean {
  return (
    error instanceof EmailConflictError ||
    error instanceof InvalidEmailError ||
    error instanceof UserStateError
  );
}

function userInputMessage(error: unknown): string {
  return error instanceof UserStateError ? STATE_ERROR : EMAIL_ERROR;
}

/** Registers the admin console user-management routes. All mutations are POSTs guarded by CSRF. */
export function registerAdminUserRoutes(app: FastifyInstance, deps: AdminRouteDeps): void {
  const ctx = createAdminContext(deps);

  const renderList = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: Record<string, unknown> = {},
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/users.ejs', {
      title: '用户管理',
      ...options,
    });

  const renderDetail = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: Record<string, unknown>,
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/user-detail.ejs', {
      title: '用户详情',
      ...options,
    });

  const renderConfirmDelete = (
    request: FastifyRequest,
    reply: FastifyReply,
    user: User,
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/confirm.ejs', {
      title: '删除用户',
      message: `即将删除用户 ${user.email}。该用户的会话与一次性令牌会同时失效。`,
      formAction: `/admin/users/${user.id}/delete`,
      backHref: `/admin/users/${user.id}`,
      confirmValue: 'DELETE',
    });

  app.get('/admin/users', async (request, reply) => {
    const q = queryString(request, 'q');
    const statusParam = queryString(request, 'status');
    const status = STATUSES.includes(statusParam as UserStatus)
      ? (statusParam as UserStatus)
      : undefined;
    const pageParam = Number.parseInt(queryString(request, 'page'), 10);
    const page = Number.isFinite(pageParam) && pageParam > 0 ? pageParam : 1;
    const result = await listUsers(ctx.pool, { q, status, page, pageSize: 20 });
    return renderList(request, reply, {
      items: result.items.map(safeUser),
      total: result.total,
      page: result.page,
      pageSize: result.pageSize,
      totalPages: Math.max(1, Math.ceil(result.total / result.pageSize)),
      q,
      statusFilter: status ?? '',
      statuses: STATUSES,
    });
  });

  app.get('/admin/users/new', async (request, reply) => {
    return renderDetail(request, reply, { mode: 'new', user: null, oneTimeLink: null });
  });

  app.post('/admin/users', async (request, reply) => {
    const body = bodyFields(request);
    try {
      const user = await createUser(
        ctx.pool,
        {
          email: stringField(body, 'email'),
          displayName: stringField(body, 'displayName'),
        },
        adminActor(request.adminSession!, request),
      );
      const issued = await issueUserActivationToken(
        ctx.pool,
        user.id,
        adminActor(request.adminSession!, request),
      );
      return renderDetail(request, reply, {
        mode: 'detail',
        user: safeUser(user),
        oneTimeLink: buildActivationUrl(ctx.config.issuer, issued.token),
        notice: '用户已创建。请立即复制下方一次性激活链接并发送给用户。',
      });
    } catch (error) {
      if (error instanceof UserNotFoundError) {
        return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
      }
      if (isUserInputError(error)) {
        return renderAdminError(ctx, request, reply, 400, userInputMessage(error));
      }
      throw error;
    }
  });

  app.get('/admin/users/:id', async (request, reply) => {
    const user = await getUserById(ctx.pool, pathToken(request, 'id'));
    if (user === null) {
      return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
    }
    return renderDetail(request, reply, {
      mode: 'detail',
      user: safeUser(user),
      oneTimeLink: null,
    });
  });

  app.post('/admin/users/:id', async (request, reply) => {
    const id = pathToken(request, 'id');
    const body = bodyFields(request);
    try {
      await updateUserProfile(
        ctx.pool,
        id,
        {
          email: stringField(body, 'email'),
          displayName: stringField(body, 'displayName'),
        },
        adminActor(request.adminSession!, request),
      );
    } catch (error) {
      if (error instanceof UserNotFoundError) {
        return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
      }
      if (isUserInputError(error)) {
        return renderAdminError(ctx, request, reply, 400, userInputMessage(error));
      }
      throw error;
    }
    return reply.code(303).header('location', `/admin/users/${id}`).send();
  });

  app.post('/admin/users/:id/status', async (request, reply) => {
    const id = pathToken(request, 'id');
    const target = stringField(bodyFields(request), 'status');
    const user = await getUserById(ctx.pool, id);
    if (user === null) {
      return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
    }
    if (target !== 'active' && target !== 'disabled') {
      return renderAdminError(ctx, request, reply, 400, LIST_ERROR);
    }
    // Task 5 review: activating a pending user would create a passwordless active account.
    if (target === 'active' && user.status !== 'disabled') {
      return renderAdminError(ctx, request, reply, 400, STATE_ERROR);
    }
    const actor = adminActor(request.adminSession!, request);
    try {
      await setUserStatus(ctx.pool, id, target, actor);
      if (target === 'disabled') {
        await revokeUserSessions(ctx.pool, user.id, 'admin_disabled', actor);
      }
    } catch (error) {
      if (error instanceof UserNotFoundError) {
        return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
      }
      throw error;
    }
    return reply.code(303).header('location', `/admin/users/${id}`).send();
  });

  app.post('/admin/users/:id/unlock', async (request, reply) => {
    const id = pathToken(request, 'id');
    try {
      await unlockUser(ctx.pool, id, adminActor(request.adminSession!, request));
    } catch (error) {
      if (error instanceof UserNotFoundError) {
        return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
      }
      throw error;
    }
    return reply.code(303).header('location', `/admin/users/${id}`).send();
  });

  app.post('/admin/users/:id/activation-link', async (request, reply) => {
    const id = pathToken(request, 'id');
    try {
      const issued = await issueUserActivationToken(
        ctx.pool,
        id,
        adminActor(request.adminSession!, request),
      );
      const user = await getUserById(ctx.pool, id);
      return renderDetail(request, reply, {
        mode: 'detail',
        user: user === null ? null : safeUser(user),
        oneTimeLink: buildActivationUrl(ctx.config.issuer, issued.token),
        notice: '新的激活链接已生成，旧链接同时失效。请立即复制并发送给用户。',
      });
    } catch (error) {
      if (error instanceof UserNotFoundError) {
        return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
      }
      if (error instanceof UserStateError) {
        return renderAdminError(ctx, request, reply, 400, STATE_ERROR);
      }
      throw error;
    }
  });

  app.post('/admin/users/:id/reset-link', async (request, reply) => {
    const id = pathToken(request, 'id');
    try {
      const issued = await issueUserPasswordResetToken(
        ctx.pool,
        id,
        adminActor(request.adminSession!, request),
      );
      const user = await getUserById(ctx.pool, id);
      return renderDetail(request, reply, {
        mode: 'detail',
        user: user === null ? null : safeUser(user),
        oneTimeLink: buildUserResetUrl(ctx.config.issuer, issued.token),
        notice: '密码重置链接已生成，旧链接同时失效。请立即复制并发送给用户。',
      });
    } catch (error) {
      if (error instanceof UserNotFoundError) {
        return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
      }
      throw error;
    }
  });

  app.get('/admin/users/:id/delete', async (request, reply) => {
    const user = await getUserById(ctx.pool, pathToken(request, 'id'));
    if (user === null) {
      return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
    }
    return renderConfirmDelete(request, reply, user);
  });

  app.post('/admin/users/:id/delete', async (request, reply) => {
    const id = pathToken(request, 'id');
    if (stringField(bodyFields(request), 'confirm') !== 'DELETE') {
      return renderAdminError(ctx, request, reply, 400, CONFIRM_ERROR);
    }
    const user = await getUserById(ctx.pool, id);
    if (user === null) {
      return renderAdminError(ctx, request, reply, 404, NOT_FOUND_ERROR);
    }
    const actor = adminActor(request.adminSession!, request);
    await softDeleteUser(ctx.pool, id, actor);
    await revokeUserSessions(ctx.pool, user.id, 'admin_deleted', actor);
    return reply.code(303).header('location', '/admin/users').send();
  });
}
