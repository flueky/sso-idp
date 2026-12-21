import type { FastifyInstance } from 'fastify';
import { getAdminSession } from '../admins/sessions.js';
import {
  ADMIN_SESSION_COOKIE,
  createAdminContext,
  csrfIsValid,
  isAdminPath,
  isPublicAdminRoute,
  preparePage,
  readCookie,
  renderAdminError,
  type AdminRouteDeps,
} from './views.js';

const CSRF_ERROR = '请求无效，请刷新页面后重试。';
const LOGIN_LOCATION = '/admin/login';

/**
 * Guards every `/admin*` route: all POSTs require a valid double-submit CSRF token, and only the
 * login/activation/reset pages are public. Anonymous requests to any other admin path are
 * redirected to the login page; the resolved session is attached to the request for handlers.
 */
export function registerAdminGuard(app: FastifyInstance, deps: AdminRouteDeps): void {
  const ctx = createAdminContext(deps);

  app.addHook('preValidation', async (request, reply) => {
    let pathname: string;
    try {
      pathname = new URL(request.url, 'http://localhost').pathname;
    } catch {
      pathname = request.url.split('?')[0] ?? '/';
    }
    if (!isAdminPath(pathname)) {
      return;
    }

    if (request.method === 'POST' && !csrfIsValid(ctx, request)) {
      return renderAdminError(ctx, request, reply, 403, CSRF_ERROR);
    }

    if (isPublicAdminRoute(request.method, pathname)) {
      return;
    }

    const rawToken = readCookie(request.headers.cookie, ADMIN_SESSION_COOKIE);
    const resolved = rawToken === undefined ? null : await getAdminSession(ctx.pool, rawToken);
    if (resolved === null) {
      preparePage(reply);
      return reply.code(303).header('location', LOGIN_LOCATION).send();
    }
    request.adminSession = resolved;
  });
}
