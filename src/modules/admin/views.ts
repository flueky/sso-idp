import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import type { AppConfig } from '../../config.js';
import type { AuditActor } from '../audit/service.js';
import type { ResolvedAdminSession } from '../admins/sessions.js';
import { deriveKey } from '../keys/keyring.js';
import { isSecureIssuer } from '../web/account.js';
import { CSRF_COOKIE_NAME, CSRF_FIELD_NAME, createCsrf, verifyCsrf } from '../web/csrf.js';

export { CSRF_COOKIE_NAME, CSRF_FIELD_NAME };

export const ADMIN_SESSION_COOKIE = 'sso_admin_session';
export const ADMIN_SESSION_COOKIE_PATH = '/admin';

declare module 'fastify' {
  interface FastifyRequest {
    adminSession?: ResolvedAdminSession;
  }
}

export interface AdminRouteDeps {
  config: AppConfig;
  pool: Pool;
}

export interface AdminContext extends AdminRouteDeps {
  csrfKey: Buffer;
}

export function createAdminContext(deps: AdminRouteDeps): AdminContext {
  return { ...deps, csrfKey: deriveKey(deps.config.appMasterKey, 'cookie-signing') };
}

export function readCookie(header: string | undefined, name: string): string | undefined {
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

function serializeCookie(name: string, value: string, path: string, config: AppConfig, clear: boolean): string {
  const attributes = [`${name}=${value}`, `Path=${path}`, 'HttpOnly', 'SameSite=Lax'];
  if (isSecureIssuer(config)) {
    attributes.push('Secure');
  }
  if (clear) {
    attributes.push('Max-Age=0');
  }
  return attributes.join('; ');
}

export function serializeAdminCookie(value: string, config: AppConfig, clear = false): string {
  return serializeCookie(ADMIN_SESSION_COOKIE, value, ADMIN_SESSION_COOKIE_PATH, config, clear);
}

export function serializeCsrfCookie(value: string, config: AppConfig): string {
  return serializeCookie(CSRF_COOKIE_NAME, value, '/', config, false);
}

export function csrfTokenFor(
  ctx: AdminContext,
  request: FastifyRequest,
  reply: FastifyReply,
): string {
  const existing = readCookie(request.headers.cookie, CSRF_COOKIE_NAME);
  const csrf = createCsrf(ctx.csrfKey, existing);
  reply.header('set-cookie', serializeCsrfCookie(csrf.cookie, ctx.config));
  return csrf.token;
}

export function csrfIsValid(ctx: AdminContext, request: FastifyRequest): boolean {
  const body = bodyFields(request);
  const field = body[CSRF_FIELD_NAME];
  return verifyCsrf(
    ctx.csrfKey,
    readCookie(request.headers.cookie, CSRF_COOKIE_NAME),
    typeof field === 'string' ? field : undefined,
  );
}

export function requestMeta(request: FastifyRequest): {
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

export function anonymousActor(request: FastifyRequest): AuditActor {
  return { type: 'anonymous', id: null, ...requestMeta(request) };
}

export function adminActor(session: ResolvedAdminSession, request: FastifyRequest): AuditActor {
  return { type: 'admin', id: session.admin.id, ...requestMeta(request) };
}

export function bodyFields(request: FastifyRequest): Record<string, unknown> {
  if (
    request.body !== null &&
    typeof request.body === 'object' &&
    !Array.isArray(request.body)
  ) {
    return request.body as Record<string, unknown>;
  }
  return {};
}

export function stringField(body: Record<string, unknown>, name: string): string {
  const value = body[name];
  return typeof value === 'string' ? value : '';
}

export function pathToken(request: FastifyRequest, name: string): string {
  const value = (request.params as Record<string, unknown>)[name];
  return typeof value === 'string' ? value : '';
}

export function queryString(request: FastifyRequest, name: string): string {
  const value = (request.query as Record<string, unknown>)[name];
  return typeof value === 'string' ? value : '';
}

export function queryFlag(request: FastifyRequest, name: string): boolean {
  const value = (request.query as Record<string, unknown>)[name];
  return value === '1' || value === 'true';
}

export function preparePage(reply: FastifyReply): void {
  reply.header('cache-control', 'no-store');
  reply.header('referrer-policy', 'no-referrer');
  reply.header('x-frame-options', 'DENY');
}

export interface AdminPageOptions {
  title: string;
  status?: number;
  error?: string | null;
  notice?: string | null;
  [key: string]: unknown;
}

/** Renders an admin ETA page with hardened headers and a refreshed double-submit CSRF token. */
export function renderAdminPage(
  ctx: AdminContext,
  request: FastifyRequest,
  reply: FastifyReply,
  template: string,
  options: AdminPageOptions,
): FastifyReply {
  preparePage(reply);
  reply.code(options.status ?? 200);
  const csrfToken = csrfTokenFor(ctx, request, reply);
  const sessionAdmin = request.adminSession?.admin;
  // Explicit projection: templates never receive passwordHash or other sensitive columns.
  const admin = sessionAdmin
    ? {
        id: sessionAdmin.id,
        email: sessionAdmin.email,
        displayName: sessionAdmin.displayName,
        role: sessionAdmin.role,
        status: sessionAdmin.status,
      }
    : null;
  return reply.type('text/html; charset=utf-8').view(template, {
    ...options,
    issuer: ctx.config.issuer,
    csrfFieldName: CSRF_FIELD_NAME,
    csrfToken,
    admin,
  });
}

/** Renders a generic error page. Never includes stack traces or sensitive values. */
export function renderAdminError(
  ctx: AdminContext,
  request: FastifyRequest,
  reply: FastifyReply,
  status: number,
  message: string,
): FastifyReply {
  return renderAdminPage(ctx, request, reply, 'admin/error.ejs', {
    title: '请求无法完成',
    status,
    error: message,
    backHref: '/admin/users',
  });
}

export function isAdminPath(pathname: string): boolean {
  return pathname === '/admin' || pathname.startsWith('/admin/');
}

const TOKEN_PATH = /^\/admin\/(?:activate|reset-password)\/[^/]+$/;

/** The only admin routes reachable without a session. Login POSTs are still CSRF-checked. */
export function isPublicAdminRoute(method: string, pathname: string): boolean {
  if (method !== 'GET' && method !== 'POST') return false;
  return pathname === '/admin/login' || TOKEN_PATH.test(pathname);
}
