import { randomUUID } from 'node:crypto';
import { importJWK, SignJWT, type JWK } from 'jose';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { AuditActor } from '../../src/modules/audit/service.js';
import { setClientStatus } from '../../src/modules/clients/service.js';
import { getProviderJwks } from '../../src/modules/keys/service.js';
import { recordProviderSessionSaved } from '../../src/modules/sessions/user-sessions.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { seedClient, seedUser } from '../helpers/oidc.js';

const systemActor: AuditActor = { type: 'system', id: null };

describe('UserInfo strict audience verification', () => {
  let pool: Pool;
  let ctx: TestAppContext;
  let providerUid: string;
  let clientId: string;
  let subject: string;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    ctx = await createTestApp(pool);
    const user = await seedUser(pool, { email: 'audience@example.com' });
    subject = user.user.id;
    const client = await seedClient(pool, ctx.encryptionKey, {
      name: 'Audience Client',
      redirectUris: ['https://client.example.com/callback'],
    });
    clientId = client.client.clientId;
    providerUid = `provider-${randomUUID()}`;
    await recordProviderSessionSaved(pool, { providerUid, userId: subject });
  });

  afterEach(async () => {
    await ctx.app.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  async function signAccessToken(overrides: Record<string, unknown> = {}): Promise<string> {
    const jwks = await getProviderJwks(pool, ctx.encryptionKey);
    const jwk = jwks.keys[0]!;
    const key = await importJWK(jwk as unknown as JWK, 'RS256');
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: ctx.config.issuer,
      sub: subject,
      aud: clientId,
      client_id: clientId,
      scope: 'openid profile email',
      sid: providerUid,
      iat: now,
      exp: now + 3600,
      jti: randomUUID(),
      ...overrides,
    };
    return new SignJWT(claims)
      .setProtectedHeader({ alg: 'RS256', kid: jwk.kid })
      .sign(key);
  }

  async function getUserIdInfo(token: string): Promise<number> {
    const response = await ctx.app.inject({
      method: 'GET',
      url: '/userinfo',
      headers: { authorization: `Bearer ${token}` },
    });
    return response.statusCode;
  }

  it('accepts a platform-issued token whose aud and client_id match an active client', async () => {
    const token = await signAccessToken();
    const response = await ctx.app.inject({
      method: 'GET',
      url: '/userinfo',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ sub: subject, name: 'Test User' });
  });

  it('rejects a token missing aud', async () => {
    expect(await getUserIdInfo(await signAccessToken({ aud: undefined }))).toBe(401);
  });

  it('rejects a token missing client_id', async () => {
    expect(await getUserIdInfo(await signAccessToken({ client_id: undefined }))).toBe(401);
  });

  it('rejects a token whose aud differs from client_id', async () => {
    expect(await getUserIdInfo(await signAccessToken({ aud: 'app_other_client' }))).toBe(401);
  });

  it('rejects a token whose aud is an array instead of the client_id string', async () => {
    expect(await getUserIdInfo(await signAccessToken({ aud: [clientId] }))).toBe(401);
  });

  it('rejects a token for a client that is no longer active', async () => {
    const stored = await pool.query<{ id: string }>(
      'SELECT id FROM clients WHERE client_id = $1',
      [clientId],
    );
    await setClientStatus(pool, stored.rows[0]!.id, 'disabled', systemActor);
    expect(await getUserIdInfo(await signAccessToken())).toBe(401);
  });

  it('rejects a token for an unknown client', async () => {
    expect(
      await getUserIdInfo(
        await signAccessToken({ aud: 'app_unknown', client_id: 'app_unknown' }),
      ),
    ).toBe(401);
  });
});
