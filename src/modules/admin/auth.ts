import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  AdminStateError,
  activateAdminWithToken,
  authenticateAdmin,
  InvalidOneTimeTokenError,
  PasswordPolicyError,
  resetAdminPasswordByToken,
} from '../admins/service.js';
import {
  createAdminSession,
  revokeAdminSession,
  revokeAllAdminSessions,
} from '../admins/sessions.js';
import {
  anonymousActor,
  adminActor,
  bodyFields,
  createAdminContext,
  pathToken,
  queryFlag,
  readCookie,
  renderAdminPage,
  requestMeta,
  serializeAdminCookie,
  stringField,
  ADMIN_SESSION_COOKIE,
  type AdminRouteDeps,
} from './views.js';

const LOGIN_ERROR = '登录失败，请检查邮箱和密码。';
const RATE_LIMIT_ERROR = '尝试次数过多，请稍后再试。';
const TOKEN_ERROR = '链接无效或已过期，请重新申请。';
const PASSWORD_ERROR = '密码不符合安全策略，请检查后重试。';
const STATE_ERROR = '当前账户状态不允许该操作。';

function isActivationError(error: unknown): boolean {
  return (
    error instanceof InvalidOneTimeTokenError ||
    error instanceof PasswordPolicyError ||
    error instanceof AdminStateError
  );
}

function activationErrorMessage(error: unknown): string {
  if (error instanceof PasswordPolicyError) return PASSWORD_ERROR;
  if (error instanceof AdminStateError) return STATE_ERROR;
  return TOKEN_ERROR;
}

/**
 * Admin console authentication pages: bootstrap activation, password reset, login and logout.
 * CSRF validation and session resolution are installed centrally by `registerAdminGuard`.
 */
export function registerAdminAuthRoutes(app: FastifyInstance, deps: AdminRouteDeps): void {
  const ctx = createAdminContext(deps);

  const renderLogin = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: { status: number; error?: string | null; notice?: string | null },
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/login.ejs', {
      title: '管理员登录',
      ...options,
    });

  const renderPasswordForm = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: {
      title: string;
      formAction: string;
      mode: 'activate' | 'reset';
      status: number;
      error?: string | null;
    },
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/activate.ejs', options);

  app.get('/admin', async (_request, reply) => {
    return reply.code(303).header('location', '/admin/users').send();
  });

  app.get('/admin/login', async (request, reply) => {
    const notice = queryFlag(request, 'activated')
      ? '管理员账户已激活，请登录。'
      : queryFlag(request, 'reset')
        ? '密码已重置，请登录。'
        : null;
    return renderLogin(request, reply, { status: 200, notice });
  });

  app.post('/admin/login', async (request, reply) => {
    const body = bodyFields(request);
    const result = await authenticateAdmin(ctx.pool, {
      email: stringField(body, 'email'),
      password: stringField(body, 'password'),
      ...requestMeta(request),
    });
    if (!result.ok) {
      const rateLimited = result.reason === 'rate_limited';
      return renderLogin(request, reply, {
        status: rateLimited ? 429 : 401,
        error: rateLimited ? RATE_LIMIT_ERROR : LOGIN_ERROR,
      });
    }

    const session = await createAdminSession(ctx.pool, result.admin.id, requestMeta(request));
    reply.header('set-cookie', serializeAdminCookie(session.token, ctx.config));
    return reply.code(303).header('location', '/admin/users').send();
  });

  app.post('/admin/logout', async (request, reply) => {
    const rawToken = readCookie(request.headers.cookie, ADMIN_SESSION_COOKIE);
    const resolved = request.adminSession;
    if (rawToken !== undefined && resolved !== undefined) {
      await revokeAdminSession(ctx.pool, rawToken, adminActor(resolved, request));
    }
    reply.header('set-cookie', serializeAdminCookie('', ctx.config, true));
    return reply.code(303).header('location', '/admin/login').send();
  });

  app.get('/admin/activate/:token', async (request, reply) => {
    const token = pathToken(request, 'token');
    return renderPasswordForm(request, reply, {
      title: '激活管理员账户',
      formAction: `/admin/activate/${encodeURIComponent(token)}`,
      mode: 'activate',
      status: 200,
    });
  });

  app.post('/admin/activate/:token', async (request, reply) => {
    const token = pathToken(request, 'token');
    const formAction = `/admin/activate/${encodeURIComponent(token)}`;
    try {
      await activateAdminWithToken(
        ctx.pool,
        token,
        stringField(bodyFields(request), 'password'),
        anonymousActor(request),
      );
    } catch (error) {
      if (isActivationError(error)) {
        return renderPasswordForm(request, reply, {
          title: '激活管理员账户',
          formAction,
          mode: 'activate',
          status: 400,
          error: activationErrorMessage(error),
        });
      }
      throw error;
    }
    return reply.code(303).header('location', '/admin/login?activated=1').send();
  });

  app.get('/admin/reset-password/:token', async (request, reply) => {
    const token = pathToken(request, 'token');
    return renderPasswordForm(request, reply, {
      title: '重置管理员密码',
      formAction: `/admin/reset-password/${encodeURIComponent(token)}`,
      mode: 'reset',
      status: 200,
    });
  });

  app.post('/admin/reset-password/:token', async (request, reply) => {
    const token = pathToken(request, 'token');
    const formAction = `/admin/reset-password/${encodeURIComponent(token)}`;
    try {
      const admin = await resetAdminPasswordByToken(
        ctx.pool,
        token,
        stringField(bodyFields(request), 'password'),
        anonymousActor(request),
      );
      // The service revokes sessions in its own transaction; this repeats the revocation
      // idempotently so the route contract holds even if the service changes later.
      await revokeAllAdminSessions(ctx.pool, admin.id, anonymousActor(request));
    } catch (error) {
      if (isActivationError(error)) {
        return renderPasswordForm(request, reply, {
          title: '重置管理员密码',
          formAction,
          mode: 'reset',
          status: 400,
          error: activationErrorMessage(error),
        });
      }
      throw error;
    }
    return reply.code(303).header('location', '/admin/login?reset=1').send();
  });
}
