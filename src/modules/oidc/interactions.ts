import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Interaction } from 'oidc-provider';
import type { Pool } from 'pg';
import { isSecureIssuer, type AppConfig } from '../../config.js';
import { authenticateUser } from '../accounts/authenticate.js';
import { writeAudit } from '../audit/service.js';
import { canUserAccessClient } from '../access/service.js';
import { getClientByOauthClientId } from '../clients/service.js';
import { deriveKey } from '../keys/keyring.js';
import { revokeSessionByUid } from '../sessions/user-sessions.js';
import {
  CSRF_COOKIE_NAME,
  CSRF_FIELD_NAME,
  createCsrf,
  verifyCsrf,
} from '../web/csrf.js';
import type { OidcRuntime } from './provider.js';

export interface InteractionRouteDeps {
  config: AppConfig;
  pool: Pool;
  runtime: OidcRuntime;
}

const LOGIN_FAILED_MESSAGE = '登录失败，请检查邮箱和密码';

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
  if (isSecureIssuer(config.issuer)) {
    attributes.push('Secure');
  }
  return attributes.join('; ');
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderNotFound(reply: FastifyReply): FastifyReply {
  reply.header('cache-control', 'no-store');
  reply.type('text/html; charset=utf-8');
  return reply
    .code(404)
    .send(
      '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>登录请求不存在</title></head><body><p>登录请求不存在或已过期，请返回应用重新登录。</p></body></html>',
    );
}

function renderDeniedPage(clientName: string): string {
  const safeName = escapeHtml(clientName);
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>无访问权限</title>
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <main class="login-card">
    <h1>无访问权限</h1>
    <p>您没有访问 ${safeName} 的权限。请联系管理员分配访问权限后重试。</p>
  </main>
</body>
</html>`;
}

interface RenderLoginOptions {
  status: number;
  uid: string;
  clientName: string;
  error?: string | null;
}

export function registerInteractionRoutes(
  app: FastifyInstance,
  deps: InteractionRouteDeps,
): void {
  const { config, pool, runtime } = deps;
  const csrfKey = deriveKey(config.appMasterKey, 'cookie-signing');

  const renderLogin = (reply: FastifyReply, request: FastifyRequest, options: RenderLoginOptions): FastifyReply => {
    const existing = readCookie(request.headers.cookie, CSRF_COOKIE_NAME);
    const csrf = createCsrf(csrfKey, existing);
    reply.header('set-cookie', serializeCsrfCookie(csrf.cookie, config));
    reply.header('cache-control', 'no-store');
    reply.header('referrer-policy', 'no-referrer');
    reply.header('x-frame-options', 'DENY');
    reply.code(options.status);
    return reply.view('login.ejs', {
      uid: options.uid,
      clientName: options.clientName,
      error: options.error ?? null,
      csrfFieldName: CSRF_FIELD_NAME,
      csrfToken: csrf.token,
      formAction: `/interaction/${encodeURIComponent(options.uid)}/login`,
      issuer: config.issuer,
    });
  };

  const loadInteraction = async (
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<{
    uid: string;
    params: Record<string, unknown>;
    clientName: string;
    providerInteraction: Interaction;
  } | null> => {
    const requestedUid = (request.params as { uid?: unknown }).uid;
    if (typeof requestedUid !== 'string' || requestedUid.length === 0) {
      renderNotFound(reply);
      return null;
    }
    try {
      const interaction = await runtime.provider.interactionDetails(
        request.raw,
        reply.raw,
      );
      if (interaction.uid !== requestedUid) {
        renderNotFound(reply);
        return null;
      }
      const params = (interaction.params ?? {}) as Record<string, unknown>;
      const oauthClientId =
        typeof params.client_id === 'string' ? params.client_id : undefined;
      const client =
        oauthClientId !== undefined
          ? await getClientByOauthClientId(pool, oauthClientId)
          : null;
      return {
        uid: interaction.uid,
        params,
        clientName: client?.name ?? '应用',
        providerInteraction: interaction,
      };
    } catch (error) {
      request.log.warn(
        { event: 'interaction.load_failed', error: error instanceof Error ? error.name : 'Error' },
        'interaction could not be loaded',
      );
      renderNotFound(reply);
      return null;
    }
  };

  app.get('/interaction/:uid', async (request, reply) => {
    const interaction = await loadInteraction(request, reply);
    if (interaction === null) {
      return reply;
    }
    return renderLogin(reply, request, {
      status: 200,
      uid: interaction.uid,
      clientName: interaction.clientName,
    });
  });

  app.post('/interaction/:uid/login', async (request, reply) => {
    const interaction = await loadInteraction(request, reply);
    if (interaction === null) {
      return reply;
    }

    const body =
      request.body !== null &&
      typeof request.body === 'object' &&
      !Array.isArray(request.body)
        ? (request.body as Record<string, unknown>)
        : {};
    const csrfCookie = readCookie(request.headers.cookie, CSRF_COOKIE_NAME);
    const csrfField =
      typeof body[CSRF_FIELD_NAME] === 'string'
        ? (body[CSRF_FIELD_NAME] as string)
        : undefined;
    if (!verifyCsrf(csrfKey, csrfCookie, csrfField)) {
      request.log.warn(
        { event: 'interaction.csrf_rejected', uid: interaction.uid },
        'interaction CSRF verification failed',
      );
      return renderLogin(reply, request, {
        status: 401,
        uid: interaction.uid,
        clientName: interaction.clientName,
        error: LOGIN_FAILED_MESSAGE,
      });
    }

    const email = typeof body.email === 'string' ? body.email : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const userAgent =
      typeof request.headers['user-agent'] === 'string'
        ? request.headers['user-agent']
        : null;
    const login = await authenticateUser(pool, {
      email,
      password,
      ip: request.ip,
      userAgent,
      requestId: request.id,
    });
    if (!login.ok) {
      request.log.warn(
        { event: 'interaction.login_failed', reason: login.reason, uid: interaction.uid },
        'interaction login failed',
      );
      return renderLogin(reply, request, {
        status: 401,
        uid: interaction.uid,
        clientName: interaction.clientName,
        error: LOGIN_FAILED_MESSAGE,
      });
    }

    const user = login.user;
    const oauthClientId =
      typeof interaction.params.client_id === 'string'
        ? interaction.params.client_id
        : undefined;
    const client =
      oauthClientId !== undefined
        ? await getClientByOauthClientId(pool, oauthClientId)
        : null;
    const allowed =
      client !== null && (await canUserAccessClient(pool, user.id, client.id));

    if (!allowed) {
      await writeAudit(pool, {
        eventType: 'authorization.denied',
        result: 'denied',
        actor: {
          type: 'user',
          id: user.id,
          ip: request.ip,
          userAgent,
          requestId: request.id,
        },
        targetType: client !== null ? 'client' : null,
        targetId: client?.id ?? null,
        clientId: client?.clientId ?? oauthClientId ?? null,
        metadata: {
          reason: 'no_access',
          userId: user.id,
          ...(client !== null
            ? {
                clientId: client.clientId,
                clientDbId: client.id,
                clientName: client.name,
              }
            : {}),
        },
      });
      reply.header('cache-control', 'no-store');
      reply.header('referrer-policy', 'no-referrer');
      reply.type('text/html; charset=utf-8');
      return reply.code(403).send(renderDeniedPage(interaction.clientName));
    }

    // A fresh authentication always starts a new provider session: end any prior session
    // snapshot carried by this interaction (including account switches and re-login after the
    // session ledger expired) so resume cannot reuse stale session state.
    const previousSessionUid = interaction.providerInteraction.session?.uid;
    if (typeof previousSessionUid === 'string' && previousSessionUid.length > 0) {
      interaction.providerInteraction.session = undefined;
      const remainingTtl = Math.max(
        1,
        interaction.providerInteraction.exp - Math.floor(Date.now() / 1000),
      );
      await interaction.providerInteraction.save(remainingTtl);
      await revokeSessionByUid(pool, previousSessionUid, 'relogin', {
        type: 'system',
        id: null,
      });
    }

    try {
      reply.hijack();
      await runtime.provider.interactionFinished(request.raw, reply.raw, {
        login: {
          accountId: user.id,
          acr: 'pwd',
          amr: ['pwd'],
          remember: false,
        },
      });
    } catch (error) {
      request.log.error({ err: error }, 'failed to complete interaction');
      if (!reply.raw.headersSent) {
        reply.raw.statusCode = 500;
        reply.raw.setHeader('content-type', 'text/html; charset=utf-8');
        reply.raw.end(
          '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>登录失败</title></head><body><p>登录处理失败，请稍后重试。</p></body></html>',
        );
      } else if (!reply.raw.writableEnded) {
        reply.raw.end();
      }
    }
    return reply;
  });
}
