import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import {
  AdminNotFoundError,
  AdminStateError,
  changeAdminPassword,
  createAdminUser,
  EmailConflictError,
  InvalidCurrentPasswordError,
  InvalidEmailError,
  issueAdminPasswordResetToken,
  LastAdminError,
  listAdmins,
  PasswordPolicyError,
  setAdminDisabled,
  type AdminUser,
} from '../admins/service.js';
import { revokeAllAdminSessions } from '../admins/sessions.js';
import { buildAdminActivationUrl, buildAdminResetUrl } from '../web/urls.js';
import {
  adminActor,
  bodyFields,
  createAdminContext,
  pathToken,
  preparePage,
  renderAdminError,
  renderAdminPage,
  serializeAdminCookie,
  stringField,
  type AdminRouteDeps,
} from './views.js';

const CONFIRM_ERROR = '请输入 CREATE 以确认创建管理员。';
const EMAIL_ERROR = '邮箱格式不正确或已被使用。';
const PASSWORD_ERROR = '当前密码不正确或新密码不符合安全策略。';
const STATE_ERROR = '当前管理员状态不允许该操作。';
const NOT_FOUND_ERROR = '管理员不存在。';
const LAST_ADMIN_ERROR = '不能禁用最后一个有效的超级管理员。';
const STATUS_ERROR = '管理员状态不合法。';
const createConfirmSchema = z.literal('CREATE');
const statusSchema = z.enum(['active', 'disabled']);

/** Explicit projection: never pass `passwordHash` (or any other sensitive column) to a view. */
function safeAdmin(admin: AdminUser) {
  return {
    id: admin.id,
    email: admin.email,
    displayName: admin.displayName,
    role: admin.role,
    status: admin.status,
    lastLoginAt: admin.lastLoginAt === null ? null : admin.lastLoginAt.toISOString(),
    createdAt: admin.createdAt.toISOString(),
  };
}

function adminErrorStatus(error: unknown): { status: number; message: string } | null {
  if (error instanceof LastAdminError) return { status: 409, message: LAST_ADMIN_ERROR };
  if (error instanceof AdminNotFoundError) return { status: 404, message: NOT_FOUND_ERROR };
  if (error instanceof AdminStateError) return { status: 400, message: STATE_ERROR };
  if (
    error instanceof EmailConflictError ||
    error instanceof InvalidEmailError ||
    error instanceof z.ZodError
  ) {
    return { status: 400, message: EMAIL_ERROR };
  }
  if (
    error instanceof InvalidCurrentPasswordError ||
    error instanceof PasswordPolicyError
  ) {
    return { status: 400, message: PASSWORD_ERROR };
  }
  return null;
}

/** Admin console for administrator accounts plus the current admin's own password page. */
export function registerAdminAdminRoutes(app: FastifyInstance, deps: AdminRouteDeps): void {
  const ctx = createAdminContext(deps);

  const renderAdmins = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: Record<string, unknown> = {},
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/admins.ejs', {
      title: '管理员管理',
      mode: 'list',
      admins: [],
      oneTimeLink: null,
      ...options,
    });

  const respondWithError = (
    request: FastifyRequest,
    reply: FastifyReply,
    error: unknown,
  ): FastifyReply | null => {
    const mapped = adminErrorStatus(error);
    return mapped === null
      ? null
      : renderAdminError(ctx, request, reply, mapped.status, mapped.message);
  };

  app.get('/admin/admins', async (request, reply) => {
    const admins = await listAdmins(ctx.pool);
    return renderAdmins(request, reply, { admins: admins.map(safeAdmin) });
  });

  app.get('/admin/admins/new', async (request, reply) => {
    return renderAdmins(request, reply, { mode: 'new' });
  });

  app.post('/admin/admins', async (request, reply) => {
    const body = bodyFields(request);
    if (!createConfirmSchema.safeParse(stringField(body, 'confirm')).success) {
      return renderAdminError(ctx, request, reply, 400, CONFIRM_ERROR);
    }
    try {
      const emailSchema = z.string().trim().min(3).max(320);
      const email = emailSchema.parse(stringField(body, 'email'));
      const issued = await createAdminUser(
        ctx.pool,
        { email, displayName: stringField(body, 'displayName') },
        adminActor(request.adminSession!, request),
      );
      const admins = await listAdmins(ctx.pool);
      return renderAdmins(request, reply, {
        admins: admins.map(safeAdmin),
        oneTimeLink: buildAdminActivationUrl(ctx.config.issuer, issued.token),
        notice: '管理员已创建。请立即复制下方一次性激活链接并发送给对方。',
      });
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.post('/admin/admins/:id/status', async (request, reply) => {
    const id = pathToken(request, 'id');
    const parsedStatus = statusSchema.safeParse(stringField(bodyFields(request), 'status'));
    if (!parsedStatus.success) {
      return renderAdminError(ctx, request, reply, 400, STATUS_ERROR);
    }
    try {
      await setAdminDisabled(
        ctx.pool,
        id,
        parsedStatus.data === 'disabled',
        adminActor(request.adminSession!, request),
      );
      preparePage(reply);
      return reply.code(303).header('location', '/admin/admins').send();
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.post('/admin/admins/:id/reset-link', async (request, reply) => {
    const id = pathToken(request, 'id');
    try {
      const issued = await issueAdminPasswordResetToken(
        ctx.pool,
        id,
        adminActor(request.adminSession!, request),
      );
      const admins = await listAdmins(ctx.pool);
      return renderAdmins(request, reply, {
        admins: admins.map(safeAdmin),
        oneTimeLink: buildAdminResetUrl(ctx.config.issuer, issued.token),
        notice: '密码重置链接已生成，旧链接同时失效。请立即复制并发送给目标管理员。',
      });
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.get('/admin/account', async (request, reply) => {
    return renderAdminPage(ctx, request, reply, 'admin/admin-account.ejs', {
      title: '修改我的密码',
      admin: request.adminSession?.admin ?? null,
    });
  });

  app.post('/admin/account', async (request, reply) => {
    const body = bodyFields(request);
    const actor = adminActor(request.adminSession!, request);
    const schema = z.object({
      currentPassword: z.string().min(1),
      newPassword: z.string().min(1),
    });
    const parsed = schema.safeParse({
      currentPassword: stringField(body, 'currentPassword'),
      newPassword: stringField(body, 'newPassword'),
    });
    if (!parsed.success) {
      return renderAdminError(ctx, request, reply, 400, PASSWORD_ERROR);
    }
    try {
      await changeAdminPassword(
        ctx.pool,
        actor.id!,
        parsed.data.currentPassword,
        parsed.data.newPassword,
        actor,
      );
      // The service revokes sessions in its own transaction; repeat idempotently so the route
      // contract holds even if the service changes later.
      await revokeAllAdminSessions(ctx.pool, actor.id!, actor);
      reply.header('set-cookie', serializeAdminCookie('', ctx.config, true));
      preparePage(reply);
      return reply.code(303).header('location', '/admin/login?password_changed=1').send();
    } catch (error) {
      const response = respondWithError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });
}
