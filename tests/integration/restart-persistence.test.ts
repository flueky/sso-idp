import { createLocalJWKSet, jwtVerify, type JWK } from 'jose';
import * as oidcClient from 'openid-client';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { setClientAssignments } from '../../src/modules/access/service.js';
import {
  activateUser,
  createUser,
  issueUserActivationToken,
} from '../../src/modules/accounts/users.js';
import { bootstrapFirstAdmin } from '../../src/modules/admins/service.js';
import { createClient, updateClient } from '../../src/modules/clients/service.js';
import { deriveKey } from '../../src/modules/keys/keyring.js';
import { revokeSessionByUid } from '../../src/modules/sessions/user-sessions.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { startListeningTestApp, type ListeningTestApp } from '../helpers/listening-app.js';
import {
  createPkce,
  discoverOidcClient,
  makeAuthorizationUrl,
  parseLoginForm,
  performLoginFlow,
  reservePort,
  startCallbackServer,
  TestBrowser,
  waitFor,
} from '../helpers/oidc.js';

const systemActor = { type: 'system' as const, id: null };
const MASTER_KEY = Buffer.alloc(32, 7);
const ADMIN_PASSWORD = 'Restart-Admin-Password-123';
const USER_PASSWORD = 'Restart-User-Password-123';

function pkceParams(redirectUri: string, state: string, nonce: string, challenge: string) {
  return {
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid profile email',
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  };
}

describe('app/runtime restart persistence', () => {
  let pool: Pool;
  let port: number;
  let baseUrl: string;
  const apps: ListeningTestApp[] = [];

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    port = await reservePort();
    baseUrl = `http://127.0.0.1:${port}`;
  });

  afterEach(async () => {
    for (const app of apps.splice(0)) {
      await app.close();
    }
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('keeps unconsumed codes, JWKS, SSO/admin cookies across restart and revoked sessions stay revoked', async () => {
    const encryptionKey = deriveKey(MASTER_KEY, 'encryption');
    const first = await startListeningTestApp(pool, {}, { port });
    apps.push(first);

    // 管理员 bootstrap + 激活 + 登录，拿到管理员会话 Cookie。
    const { admin, token: adminToken } = await bootstrapFirstAdmin(
      pool,
      'admin-restart@example.com',
    );
    const adminActivateUrl = `${baseUrl}/admin/activate/${adminToken}`;
    const adminBrowser = new TestBrowser();
    const activatePage = await adminBrowser.request(adminActivateUrl);
    expect(activatePage.status).toBe(200);
    const activateForm = parseLoginForm(activatePage.body);
    const activateRes = await adminBrowser.postForm(
      new URL(activateForm.action, adminActivateUrl),
      { _csrf: activateForm.csrf, password: ADMIN_PASSWORD },
    );
    expect(activateRes.status).toBe(303);
    const adminLoginUrl = `${baseUrl}/admin/login`;
    const adminLoginPage = await adminBrowser.request(adminLoginUrl);
    const adminLoginForm = parseLoginForm(adminLoginPage.body);
    const adminLoginRes = await adminBrowser.postForm(
      new URL(adminLoginForm.action, adminLoginUrl),
      { _csrf: adminLoginForm.csrf, email: admin.email, password: ADMIN_PASSWORD },
    );
    expect(adminLoginRes.status).toBe(303);
    const adminCookie = adminBrowser.jar.get('sso_admin_session');
    expect(adminCookie).toBeTruthy();

    // 用户与客户端。
    const created = await createUser(
      pool,
      { email: 'restart-user@example.com', displayName: 'Restart User' },
      systemActor,
    );
    const { token: userToken } = await issueUserActivationToken(pool, created.id, systemActor);
    const user = await activateUser(pool, userToken, USER_PASSWORD, systemActor);
    const createdClient = await createClient(
      pool,
      encryptionKey,
      {
        name: 'Restart Client',
        clientType: 'web',
        tokenEndpointAuthMethod: 'client_secret_basic',
        redirectUris: ['http://127.0.0.1:9/callback'],
        allowedScopes: ['openid', 'profile', 'email'],
      },
      systemActor,
    );
    await setClientAssignments(pool, createdClient.client.id, [{ subjectType: 'all' }], systemActor);

    // 真实 HTTP 端口上的回调服务，避免把 code 暴露在日志中。
    const callback = await startCallbackServer();
    try {
      await updateClient(
        pool,
        createdClient.client.id,
        { redirectUris: [callback.redirectUri] },
        systemActor,
      );
      first.runtime.invalidateClient(createdClient.client.clientId);

      const config = await discoverOidcClient({
        issuer: baseUrl,
        clientId: createdClient.client.clientId,
        clientSecret: createdClient.rawSecret,
        tokenEndpointAuthMethod: 'client_secret_basic',
      });

      const activeBrowser = new TestBrowser();
      const auth1Pkce = await createPkce();
      const state1 = `state-${Date.now()}-1`;
      const nonce1 = `nonce-${Date.now()}-1`;
      const auth1 = makeAuthorizationUrl(
        config,
        pkceParams(callback.redirectUri, state1, nonce1, auth1Pkce.codeChallenge),
      );
      const flow1 = await performLoginFlow({
        browser: activeBrowser,
        authorizationUrl: auth1,
        redirectUri: callback.redirectUri,
        email: user.email,
        password: USER_PASSWORD,
      });
      expect(flow1.status).toBe('completed');
      const callbackUrl = flow1.callbackUrl!;
      const code = callbackUrl.searchParams.get('code')!;
      expect(code).toBeTruthy();

      const activeLedger = await waitFor(async () => {
        const result = await pool.query<{ provider_uid: string }>(
          `SELECT provider_uid FROM user_sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1`,
          [user.id],
        );
        return result.rows[0] ?? null;
      });

      // 第二条会话在重启前被撤销。
      const revokedBrowser = new TestBrowser();
      const authRPkce = await createPkce();
      const stateR = `state-${Date.now()}-r`;
      const nonceR = `nonce-${Date.now()}-r`;
      const authR = makeAuthorizationUrl(
        config,
        pkceParams(callback.redirectUri, stateR, nonceR, authRPkce.codeChallenge),
      );
      const flowR = await performLoginFlow({
        browser: revokedBrowser,
        authorizationUrl: authR,
        redirectUri: callback.redirectUri,
        email: user.email,
        password: USER_PASSWORD,
      });
      expect(flowR.status).toBe('completed');
      const revokedLedger = await waitFor(async () => {
        const result = await pool.query<{ provider_uid: string }>(
          `SELECT provider_uid FROM user_sessions
            WHERE user_id = $1 AND provider_uid <> $2
            ORDER BY created_at DESC LIMIT 1`,
          [user.id, activeLedger.provider_uid],
        );
        return result.rows[0] ?? null;
      });
      await revokeSessionByUid(pool, revokedLedger.provider_uid, 'test-revoke', systemActor);
      const revokedState = await pool.query<{ revoked_at: Date | null }>(
        `SELECT revoked_at FROM user_sessions WHERE provider_uid = $1`,
        [revokedLedger.provider_uid],
      );
      expect(revokedState.rows[0]?.revoked_at).toBeTruthy();

      const jwksBefore = (await (await fetch(`${baseUrl}/.well-known/jwks.json`)).json()) as {
        keys: JWK[];
      };
      expect(jwksBefore.keys.length).toBeGreaterThan(0);
      const activeKid = jwksBefore.keys[0]!.kid;
      expect(activeKid).toBeTruthy();

      // 关闭第一份 app/runtime，保留 DB 与密钥；第二份复用同一 DB/配置。
      await first.close();
      const second = await startListeningTestApp(pool, {}, { port });
      apps.push(second);

      const jwksAfter = (await (await fetch(`${baseUrl}/.well-known/jwks.json`)).json()) as {
        keys: JWK[];
      };
      expect(jwksAfter.keys.map((key) => key.kid)).toContain(activeKid);
      const localJwks = createLocalJWKSet({ keys: jwksAfter.keys });

      // 重启前拿到的授权码仍可兑换，ID Token 可用重启后的 JWKS 验证。
      const tokens = await oidcClient.authorizationCodeGrant(config, callbackUrl, {
        pkceCodeVerifier: auth1Pkce.codeVerifier,
        expectedState: state1,
        expectedNonce: nonce1,
      });
      expect(tokens.access_token).toBeTruthy();
      expect(tokens.id_token).toBeTruthy();
      const claims = await jwtVerify(tokens.id_token!, localJwks, {
        issuer: baseUrl,
        audience: createdClient.client.clientId,
        algorithms: ['RS256'],
      });
      expect(claims.payload.sub).toBe(user.id);

      // 已有 SSO Cookie 在第二份 app 上仍可复用，无需重新登录。
      const auth2Pkce = await createPkce();
      const state2 = `state-${Date.now()}-2`;
      const nonce2 = `nonce-${Date.now()}-2`;
      const auth2 = makeAuthorizationUrl(
        config,
        pkceParams(callback.redirectUri, state2, nonce2, auth2Pkce.codeChallenge),
      );
      const flow2 = await performLoginFlow({
        browser: activeBrowser,
        authorizationUrl: auth2,
        redirectUri: callback.redirectUri,
        email: user.email,
        password: USER_PASSWORD,
      });
      expect(flow2.status).toBe('completed');
      expect(flow2.loginPage).toBeUndefined();
      expect(flow2.callbackUrl!.searchParams.get('code')).toBeTruthy();

      // 管理员会话 Cookie 在重启后仍有效。
      const adminPage = await fetch(`${baseUrl}/admin/users`, {
        headers: { cookie: `sso_admin_session=${adminCookie}` },
        redirect: 'manual',
      });
      expect(adminPage.status).toBe(200);

      // 重启前撤销的 SSO 会话在重启后依然无法复用。
      const authR2Pkce = await createPkce();
      const stateR2 = `state-${Date.now()}-r2`;
      const nonceR2 = `nonce-${Date.now()}-r2`;
      const authR2 = makeAuthorizationUrl(
        config,
        pkceParams(callback.redirectUri, stateR2, nonceR2, authR2Pkce.codeChallenge),
      );
      const resR2 = await revokedBrowser.request(authR2);
      expect(resR2.status).toBe(303);
      const location = new URL(resR2.headers.get('location')!, baseUrl);
      expect(location.pathname).toMatch(/^\/interaction\//);
      expect(location.searchParams.get('code')).toBeNull();
    } finally {
      await callback.close();
    }
  });
});
