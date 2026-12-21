import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  decodeJwt,
  decodeProtectedHeader,
  importJWK,
  jwtVerify,
  type JWK,
  type JWTPayload,
} from 'jose';
import type { Pool } from 'pg';
import type { AppConfig } from '../../config.js';
import { getUserById } from '../accounts/users.js';
import { getClientByOauthClientId } from '../clients/service.js';
import { getPublicJwks } from '../keys/service.js';
import { getSettings } from '../settings/service.js';
import {
  getUserSessionByProviderUid,
  isUserSessionActive,
} from '../sessions/user-sessions.js';
import { buildUserClaims, userinfoResource } from './claims.js';

export { userinfoResource };

export interface UserInfoRouteDeps {
  config: AppConfig;
  pool: Pool;
}

const INVALID_TOKEN_HEADER = 'Bearer error="invalid_token"';

function sendInvalidToken(reply: FastifyReply): FastifyReply {
  reply.header('cache-control', 'no-store');
  reply.header('www-authenticate', INVALID_TOKEN_HEADER);
  return reply.code(401).send({ error: 'invalid_token' });
}

function readBearerToken(request: FastifyRequest): string | null {
  const header = request.headers.authorization;
  if (typeof header !== 'string') return null;
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  return match ? match[1]! : null;
}

async function resolveAllowedPublicOrigin(
  pool: Pool,
  originHeader: string | undefined,
): Promise<string | null> {
  if (typeof originHeader !== 'string' || originHeader.length === 0 || originHeader === 'null') {
    return null;
  }
  let origin: string;
  try {
    const parsed = new URL(originHeader);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') {
      return null;
    }
    origin = parsed.origin;
  } catch {
    return null;
  }

  const clients = await pool.query<{ redirect_uris: unknown }>(
    `SELECT redirect_uris
       FROM clients
      WHERE client_type IN ('spa', 'native')
        AND status = 'active'`,
  );
  for (const row of clients.rows) {
    if (!Array.isArray(row.redirect_uris)) continue;
    for (const uri of row.redirect_uris) {
      if (typeof uri !== 'string') continue;
      try {
        if (new URL(uri).origin === origin) {
          return origin;
        }
      } catch {
        // Ignore malformed stored redirect URIs.
      }
    }
  }
  return null;
}

function addCorsResponseHeaders(
  reply: FastifyReply,
  origin: string,
  preflight: boolean,
): void {
  reply.header('access-control-allow-origin', origin);
  reply.header('vary', 'Origin');
  if (preflight) {
    reply.header('access-control-allow-methods', 'GET, POST');
    reply.header('access-control-allow-headers', 'Authorization, Content-Type');
  }
}

/**
 * Extracts the audience from the unverified token so that jwtVerify can be pinned to it.
 * P0 access tokens always carry aud and client_id as the same client id string; anything else
 * is rejected before signature verification, so a future claim-shape change cannot weaken the
 * audience check.
 */
function readExpectedAudience(token: string): string | null {
  let claims: JWTPayload;
  try {
    claims = decodeJwt(token);
  } catch {
    return null;
  }
  const clientId = claims.client_id;
  const audience = claims.aud;
  if (typeof clientId !== 'string' || clientId.length === 0) {
    return null;
  }
  if (typeof audience !== 'string' || audience !== clientId) {
    return null;
  }
  return clientId;
}

function validateAudienceConsistency(payload: JWTPayload, expectedAudience: string): boolean {
  return (
    typeof payload.client_id === 'string' &&
    payload.client_id === expectedAudience &&
    typeof payload.aud === 'string' &&
    payload.aud === expectedAudience
  );
}

export function registerUserInfoRoute(
  app: FastifyInstance,
  deps: UserInfoRouteDeps,
): void {
  const { config, pool } = deps;

  app.options('/userinfo', async (request, reply) => {
    const origin = await resolveAllowedPublicOrigin(pool, request.headers.origin);
    if (origin !== null) {
      addCorsResponseHeaders(reply, origin, true);
    }
    reply.header('cache-control', 'no-store');
    return reply.code(204).send();
  });

  const handler = async (
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<FastifyReply> => {
    const origin = await resolveAllowedPublicOrigin(pool, request.headers.origin);
    if (origin !== null) {
      addCorsResponseHeaders(reply, origin, false);
    }

    const token = readBearerToken(request);
    if (token === null) {
      return sendInvalidToken(reply);
    }
    const expectedAudience = readExpectedAudience(token);
    if (expectedAudience === null) {
      return sendInvalidToken(reply);
    }

    let payload: JWTPayload;
    try {
      const header = decodeProtectedHeader(token);
      if (header.alg !== 'RS256' || typeof header.kid !== 'string') {
        return sendInvalidToken(reply);
      }
      const jwks = await getPublicJwks(pool);
      const jwk = jwks.keys.find((candidate) => candidate.kid === header.kid);
      if (jwk === undefined) {
        return sendInvalidToken(reply);
      }
      const key = await importJWK(jwk as unknown as JWK, 'RS256');
      const verified = await jwtVerify(token, key, {
        algorithms: ['RS256'],
        issuer: config.issuer,
        audience: expectedAudience,
      });
      payload = verified.payload;
    } catch (error) {
      request.log.debug(
        { event: 'userinfo.token_rejected', error: error instanceof Error ? error.name : 'Error' },
        'userinfo access token rejected',
      );
      return sendInvalidToken(reply);
    }

    if (typeof payload.exp !== 'number') {
      return sendInvalidToken(reply);
    }
    if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
      return sendInvalidToken(reply);
    }
    if (typeof payload.scope !== 'string') {
      return sendInvalidToken(reply);
    }
    const scopes = payload.scope.split(/\s+/).filter((scope) => scope.length > 0);
    if (!scopes.includes('openid')) {
      return sendInvalidToken(reply);
    }
    if (!validateAudienceConsistency(payload, expectedAudience)) {
      return sendInvalidToken(reply);
    }
    const client = await getClientByOauthClientId(pool, expectedAudience);
    if (!client || client.status !== 'active') {
      return sendInvalidToken(reply);
    }
    if (typeof payload.sid !== 'string' || payload.sid.length === 0) {
      return sendInvalidToken(reply);
    }

    const user = await getUserById(pool, payload.sub);
    if (!user || user.deletedAt !== null || user.status !== 'active') {
      return sendInvalidToken(reply);
    }

    const session = await getUserSessionByProviderUid(pool, payload.sid);
    if (!session || session.userId.toLowerCase() !== user.id.toLowerCase()) {
      return sendInvalidToken(reply);
    }
    const settings = await getSettings(pool);
    if (!isUserSessionActive(session, settings)) {
      return sendInvalidToken(reply);
    }

    reply.header('cache-control', 'no-store');
    reply.header('content-type', 'application/json; charset=utf-8');
    return reply.send(buildUserClaims(user, payload.scope));
  };

  app.get('/userinfo', handler);
  app.post('/userinfo', handler);
}
