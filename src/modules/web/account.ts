import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import type { AppConfig } from '../../config.js';
import { authenticateUser } from '../accounts/authenticate.js';
import {
  activateUser,
  changeUserPassword,
  InvalidCurrentPasswordError,
  InvalidOneTimeTokenError,
  PasswordPolicyError,
  resetUserPasswordByToken,
  UserNotFoundError,
  UserStateError,
  type User,
} from '../accounts/users.js';
import { deriveKey } from '../keys/keyring.js';
import {
  PORTAL_SESSION_COOKIE_NAME,
  PORTAL_SESSION_COOKIE_PATH,
  createPortalSession,
  getPortalSession,
  revokeAllPortalSessions,
  revokePortalSession,
  type ResolvedPortalSession,
} from '../sessions/portal-sessions.js';
import {
  listUserSessions,
  revokeSessionByUid,
  revokeUserSessions,
  type UserSession,
} from '../sessions/user-sessions.js';
import type { AuditActor } from '../audit/service.js';
import { CSRF_COOKIE_NAME, CSRF_FIELD_NAME, createCsrf, verifyCsrf } from './csrf.js';

export interface AccountRouteDeps {
  config: AppConfig;
  pool: Pool;
}

const GENERIC_TOKEN_ERROR = '链接无效或已过期，请重新申请。';
const GENERIC_PASSWORD_ERROR = '密码不符合安全策略，请检查后重试。';
const LOGIN_ERROR = '登录失败，请检查邮箱和密码。';
const RATE_LIMIT_ERROR = '尝试次数过多，请稍后再试。';
const REQUEST_ERROR = '请求无效，请刷新页面后重试。';

/**
 * `loadConfig` validates ISSUER with `new URL()` (which lowercases the scheme) but preserves the
 * original string, so comparing with `startsWith('https://')` misses e.g. `HTTPS://idp.test`.
 */
export function isSecureIssuer(config: AppConfig): boolean {
  try {
    return new URL(config.issuer).protocol === 'https:';
  } catch {
    return false;
  }
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function renderSimplePage(message: string): string {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>请求无效</title></head><body><p>${escapeHtml(message)}</p></body></html>`;
}

function readCookie(header: string | undefined, name: string): string | undefined {
  if (typeof header !== 'string' || header.length === 0) return undefined;
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    const separator = trimmed.indexOf('=');
    if (separator <= 0) continue;
    if (trimmed.slice(0, separator).trim() === name) {
      return trimmed.slice(separator + 1).trim();
    }
  }
  return undefined;
}

function serializeCsrfCookie(value: string, config: AppConfig): string {
  const attributes = [
    `${CSRF_COOKIE_NAME}=${value}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
  ];
  if (isSecureIssuer(config)) {
    attributes.push('Secure');
  }
  return attributes.join('; ');
}

function serializePortalCookie(value: string, config: AppConfig, clear = false): string {
  const attributes = [
    `${PORTAL_SESSION_COOKIE_NAME}=${clear ? '' : value}`,
    `Path=${PORTAL_SESSION_COOKIE_PATH}`,
    'HttpOnly',
    'SameSite=Lax',
  ];
  if (isSecureIssuer(config)) {
    attributes.push('Secure');
  }
  if (clear) {
    attributes.push('Max-Age=0');
  }
  return attributes.join('; ');
}

function requestMeta(request: FastifyRequest): {
  ip: string;
  userAgent: string | null;
  requestId: string;
} {
  return {
    ip: request.ip,
    userAgent:
      typeof request.headers['user-agent'] === 'string' ? request.headers['user-agent'] : null,
    requestId: request.id,
  };
}

function anonymousActor(request: FastifyRequest): AuditActor {
  return { type: 'anonymous', id: null, ...requestMeta(request) };
}

function userActor(user: User, request: FastifyRequest): AuditActor {
  return { type: 'user', id: user.id, ...requestMeta(request) };
}

function bodyFields(request: FastifyRequest): Record<string, unknown> {
  if (
    request.body !== null &&
    typeof request.body === 'object' &&
    !Array.isArray(request.body)
  ) {
    return request.body as Record<string, unknown>;
  }
  return {};
}

function stringField(body: Record<string, unknown>, name: string): string {
  const value = body[name];
  return typeof value === 'string' ? value : '';
}

function pathToken(request: FastifyRequest, name: string): string {
  const value = (request.params as Record<string, unknown>)[name];
  return typeof value === 'string' ? value : '';
}

function queryFlag(request: FastifyRequest, name: string): boolean {
  const value = (request.query as Record<string, unknown>)[name];
  return value === '1' || value === 'true';
}

function preparePage(reply: FastifyReply): void {
  reply.header('cache-control', 'no-store');
  reply.header('referrer-policy', 'no-referrer');
  reply.header('x-frame-options', 'DENY');
}

function renderPage(
  reply: FastifyReply,
  template: string,
  data: Record<string, unknown>,
): FastifyReply {
  return reply.type('text/html; charset=utf-8').view(template, data);
}

function isTokenOrPasswordError(error: unknown): boolean {
  return (
    error instanceof InvalidOneTimeTokenError ||
    error instanceof PasswordPolicyError ||
    error instanceof UserStateError ||
    error instanceof UserNotFoundError
  );
}

/**
 * Registers the unauthenticated activation/reset pages and the `/account` self-service portal.
 * Every state change is a POST protected by double-submit CSRF; all output is rendered by ETA
 * templates whose `<%= %>` interpolation is HTML-escaped.
 */
export function registerAccountRoutes(app: FastifyInstance, deps: AccountRouteDeps): void {
  const { config, pool } = deps;
  const csrfKey = deriveKey(config.appMasterKey, 'cookie-signing');

  const csrfTokenFor = (request: FastifyRequest, reply: FastifyReply): string => {
    const existing = readCookie(request.headers.cookie, CSRF_COOKIE_NAME);
    const csrf = createCsrf(csrfKey, existing);
    reply.header('set-cookie', serializeCsrfCookie(csrf.cookie, config));
    return csrf.token;
  };

  const csrfIsValid = (request: FastifyRequest): boolean => {
    const body = bodyFields(request);
    const field = body[CSRF_FIELD_NAME];
    return verifyCsrf(
      csrfKey,
      readCookie(request.headers.cookie, CSRF_COOKIE_NAME),
      typeof field === 'string' ? field : undefined,
    );
  };

  const renderTokenForm = (
    reply: FastifyReply,
    request: FastifyRequest,
    options: {
      template: string;
      title: string;
      action: string;
      status: number;
      error?: string | null;
    },
  ): FastifyReply => {
    preparePage(reply);
    reply.code(options.status);
    return renderPage(reply, options.template, {
      title: options.title,
      formAction: options.action,
      csrfFieldName: CSRF_FIELD_NAME,
      csrfToken: csrfTokenFor(request, reply),
      error: options.error ?? null,
      issuer: config.issuer,
    });
  };

  const renderLogin = (
    reply: FastifyReply,
    request: FastifyRequest,
    options: { status: number; error?: string | null; notice?: string | null },
  ): FastifyReply => {
    preparePage(reply);
    reply.code(options.status);
    return renderPage(reply, 'account-login.ejs', {
      csrfFieldName: CSRF_FIELD_NAME,
      csrfToken: csrfTokenFor(request, reply),
      error: options.error ?? null,
      notice: options.notice ?? null,
      issuer: config.issuer,
    });
  };

  const resolvePortal = async (
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<ResolvedPortalSession | null> => {
    const resolved = await getPortalSession(
      pool,
      readCookie(request.headers.cookie, PORTAL_SESSION_COOKIE_NAME) ?? '',
    );
    if (resolved === null) {
      reply.code(303).header('location', '/account/login').send();
      return null;
    }
    return resolved;
  };

  const renderAccount = async (
    request: FastifyRequest,
    reply: FastifyReply,
    resolved: ResolvedPortalSession,
    options: { status?: number; error?: string | null; notice?: string | null } = {},
  ): Promise<FastifyReply> => {
    const sessions: UserSession[] = await listUserSessions(pool, {
      userId: resolved.user.id,
      activeOnly: true,
    });
    preparePage(reply);
    reply.code(options.status ?? 200);
    return renderPage(reply, 'account.ejs', {
      user: resolved.user,
      sessions,
      csrfFieldName: CSRF_FIELD_NAME,
      csrfToken: csrfTokenFor(request, reply),
      error: options.error ?? null,
      notice:
        options.notice ??
        (queryFlag(request, 'password_changed') ? '密码已修改，其他会话已退出。' : null),
      issuer: config.issuer,
    });
  };

  const sendSimple = (reply: FastifyReply, status: number, message: string): FastifyReply => {
    preparePage(reply);
    reply.code(status);
    return reply.type('text/html; charset=utf-8').send(renderSimplePage(message));
  };

  app.get('/activate/:token', async (request, reply) => {
    const token = pathToken(request, 'token');
    return renderTokenForm(reply, request, {
      template: 'activate.ejs',
      title: '设置密码',
      action: `/activate/${encodeURIComponent(token)}`,
      status: 200,
    });
  });

  app.post('/activate/:token', async (request, reply) => {
    const token = pathToken(request, 'token');
    if (!csrfIsValid(request)) {
      return renderTokenForm(reply, request, {
        template: 'activate.ejs',
        title: '设置密码',
        action: `/activate/${encodeURIComponent(token)}`,
        status: 400,
        error: REQUEST_ERROR,
      });
    }
    const password = stringField(bodyFields(request), 'password');
    try {
      await activateUser(pool, token, password, anonymousActor(request));
    } catch (error) {
      if (isTokenOrPasswordError(error)) {
        return renderTokenForm(reply, request, {
          template: 'activate.ejs',
          title: '设置密码',
          action: `/activate/${encodeURIComponent(token)}`,
          status: 400,
          error: error instanceof PasswordPolicyError ? GENERIC_PASSWORD_ERROR : GENERIC_TOKEN_ERROR,
        });
      }
      throw error;
    }
    return reply.code(303).header('location', '/account/login?activated=1').send();
  });

  app.get('/reset-password/:token', async (request, reply) => {
    const token = pathToken(request, 'token');
    return renderTokenForm(reply, request, {
      template: 'reset-password.ejs',
      title: '重置密码',
      action: `/reset-password/${encodeURIComponent(token)}`,
      status: 200,
    });
  });

  app.post('/reset-password/:token', async (request, reply) => {
    const token = pathToken(request, 'token');
    if (!csrfIsValid(request)) {
      return renderTokenForm(reply, request, {
        template: 'reset-password.ejs',
        title: '重置密码',
        action: `/reset-password/${encodeURIComponent(token)}`,
        status: 400,
        error: REQUEST_ERROR,
      });
    }
    const password = stringField(bodyFields(request), 'password');
    let user: User;
    try {
      user = await resetUserPasswordByToken(pool, token, password, anonymousActor(request));
    } catch (error) {
      if (isTokenOrPasswordError(error)) {
        return renderTokenForm(reply, request, {
          template: 'reset-password.ejs',
          title: '重置密码',
          action: `/reset-password/${encodeURIComponent(token)}`,
          status: 400,
          error: error instanceof PasswordPolicyError ? GENERIC_PASSWORD_ERROR : GENERIC_TOKEN_ERROR,
        });
      }
      throw error;
    }
    const actor = userActor(user, request);
    await revokeUserSessions(pool, user.id, 'password_reset', actor);
    await revokeAllPortalSessions(pool, user.id, actor);
    return reply.code(303).header('location', '/account/login?reset=1').send();
  });

  app.get('/account/login', async (request, reply) => {
    const notice = queryFlag(request, 'activated')
      ? '账户已激活，请登录。'
      : queryFlag(request, 'reset')
        ? '密码已重置，请登录。'
        : null;
    return renderLogin(reply, request, { status: 200, notice });
  });

  app.post('/account/login', async (request, reply) => {
    if (!csrfIsValid(request)) {
      return renderLogin(reply, request, { status: 401, error: LOGIN_ERROR });
    }
    const body = bodyFields(request);
    const meta = requestMeta(request);
    const result = await authenticateUser(pool, {
      email: stringField(body, 'email'),
      password: stringField(body, 'password'),
      ip: meta.ip,
      userAgent: meta.userAgent,
      requestId: meta.requestId,
    });
    if (!result.ok) {
      const rateLimited = result.reason === 'rate_limited';
      return renderLogin(reply, request, {
        status: rateLimited ? 429 : 401,
        error: rateLimited ? RATE_LIMIT_ERROR : LOGIN_ERROR,
      });
    }

    const session = await createPortalSession(pool, result.user.id, meta);
    reply.header('set-cookie', serializePortalCookie(session.token, config));
    return reply.code(303).header('location', '/account').send();
  });

  app.get('/account', async (request, reply) => {
    const resolved = await resolvePortal(request, reply);
    if (resolved === null) {
      return reply;
    }
    return renderAccount(request, reply, resolved);
  });

  app.post('/account/sessions/:id/revoke', async (request, reply) => {
    const resolved = await resolvePortal(request, reply);
    if (resolved === null) {
      return reply;
    }
    if (!csrfIsValid(request)) {
      return sendSimple(reply, 400, REQUEST_ERROR);
    }
    const sessionId = pathToken(request, 'id');
    const sessions = await listUserSessions(pool, { userId: resolved.user.id });
    const target = sessions.find((session) => session.id === sessionId);
    if (!target) {
      return sendSimple(reply, 404, '会话不存在或无权操作。');
    }
    await revokeSessionByUid(pool, target.providerUid, 'user_revoked', userActor(resolved.user, request));
    return reply.code(303).header('location', '/account').send();
  });

  app.get('/account/password', async (request, reply) => {
    const resolved = await resolvePortal(request, reply);
    if (resolved === null) {
      return reply;
    }
    return renderAccount(request, reply, resolved);
  });

  app.post('/account/password', async (request, reply) => {
    const resolved = await resolvePortal(request, reply);
    if (resolved === null) {
      return reply;
    }
    if (!csrfIsValid(request)) {
      return sendSimple(reply, 400, REQUEST_ERROR);
    }
    const body = bodyFields(request);
    const actor = userActor(resolved.user, request);
    try {
      await changeUserPassword(
        pool,
        resolved.user.id,
        stringField(body, 'currentPassword'),
        stringField(body, 'newPassword'),
        actor,
      );
    } catch (error) {
      if (error instanceof InvalidCurrentPasswordError) {
        return renderAccount(request, reply, resolved, {
          status: 400,
          error: '当前密码不正确。',
        });
      }
      if (error instanceof PasswordPolicyError) {
        return renderAccount(request, reply, resolved, {
          status: 400,
          error: GENERIC_PASSWORD_ERROR,
        });
      }
      throw error;
    }
    await revokeUserSessions(pool, resolved.user.id, 'password_changed', actor);
    await revokeAllPortalSessions(pool, resolved.user.id, actor, resolved.session.id);
    return reply.code(303).header('location', '/account?password_changed=1').send();
  });

  app.post('/account/logout', async (request, reply) => {
    if (!csrfIsValid(request)) {
      return sendSimple(reply, 400, REQUEST_ERROR);
    }
    const rawToken = readCookie(request.headers.cookie, PORTAL_SESSION_COOKIE_NAME);
    const resolved =
      rawToken === undefined ? null : await getPortalSession(pool, rawToken);
    if (resolved !== null) {
      await revokePortalSession(pool, rawToken!, userActor(resolved.user, request));
    }
    reply.header('set-cookie', serializePortalCookie('', config, true));
    return reply.code(303).header('location', '/account/login').send();
  });
}
