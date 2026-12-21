import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { createLocalJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify, type JWK } from 'jose';
import * as oidcClient from 'openid-client';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { setClientAssignments } from '../../src/modules/access/service.js';
import { setUserStatus } from '../../src/modules/accounts/users.js';
import { updateClient, type ClientRecord } from '../../src/modules/clients/service.js';
import { updateSettings } from '../../src/modules/settings/service.js';
import { revokeUserSessions } from '../../src/modules/sessions/user-sessions.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import {
  createPkce,
  createInjectFetch,
  discoverOidcClient,
  makeAuthorizationUrl,
  parseLoginForm,
  performLoginFlow,
  reservePort,
  seedClient,
  seedUser,
  startCallbackServer,
  TestBrowser,
  waitFor,
  type CallbackServer,
  type LoginFlowResult,
} from '../helpers/oidc.js';

const systemActor: AuditActor = { type: 'system', id: null };

interface SessionLedgerRow {
  id: string;
  user_id: string;
  provider_uid: string;
  revoked_at: Date | string | null;
}

function asCompleted(flow: LoginFlowResult): {
  callbackUrl: URL;
  flow: LoginFlowResult & { status: 'completed' };
} {
  expect(flow.status).toBe('completed');
  expect(flow.callbackUrl).toBeDefined();
  return { callbackUrl: flow.callbackUrl!, flow: flow as LoginFlowResult & { status: 'completed' } };
}

describe('OIDC Authorization Code flow', () => {
  let pool: Pool;
  let ctx: TestAppContext;
  let port: number;
  let baseUrl: string;
  let callback: CallbackServer;
  let browser: TestBrowser;
  const apps: FastifyInstance[] = [];

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    port = await reservePort();
    callback = await startCallbackServer();
    ctx = await createTestApp(pool, {
      ISSUER: `http://127.0.0.1:${port}`,
      ALLOW_INSECURE_HTTP: 'true',
    });
    apps.push(ctx.app);
    await ctx.app.listen({ host: '127.0.0.1', port });
    baseUrl = `http://127.0.0.1:${port}`;
    browser = new TestBrowser();
  });

  afterEach(async () => {
    for (const app of apps.splice(0)) {
      await app.close();
    }
    await callback.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  async function waitForLedger(userId: string): Promise<SessionLedgerRow> {
    return waitFor(async () => {
      const result = await pool.query<SessionLedgerRow>(
        `SELECT id, user_id, provider_uid, revoked_at
           FROM user_sessions
          WHERE user_id = $1
          ORDER BY created_at DESC
          LIMIT 1`,
        [userId],
      );
      return result.rows[0] ?? null;
    });
  }

  async function getLocalJwks(): Promise<ReturnType<typeof createLocalJWKSet>> {
    const res = await fetch(`${baseUrl}/.well-known/jwks.json`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { keys: JWK[] };
    return createLocalJWKSet({ keys: body.keys });
  }

  async function tokenRequest(
    fields: Record<string, string>,
    headers: Record<string, string> = {},
  ): Promise<{ status: number; headers: Headers; json: Record<string, unknown>; text: string }> {
    const res = await fetch(`${baseUrl}/oauth2/token`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...headers,
      },
      body: new URLSearchParams(fields).toString(),
    });
    const text = await res.text();
    let json: Record<string, unknown>;
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      json = {};
    }
    return { status: res.status, headers: res.headers, json, text };
  }

  function basicAuth(clientId: string, clientSecret: string): string {
    return `Basic ${Buffer.from(`${clientId}:${clientSecret}`, 'utf8').toString('base64')}`;
  }

  async function startAuthorization(
    config: oidcClient.Configuration,
    options: {
      scope?: string;
      prompt?: string;
      redirectUri?: string;
      method?: string;
      noPkce?: boolean;
      state?: string;
      nonce?: string;
    } = {},
  ): Promise<{
    authorizationUrl: URL;
    state: string;
    nonce: string;
    codeVerifier?: string;
  }> {
    const state = options.state ?? `state-${randomUUID()}`;
    const nonce = options.nonce ?? `nonce-${randomUUID()}`;
    const pkce = options.noPkce ? undefined : await createPkce();
    const params: Record<string, string> = {
      redirect_uri: options.redirectUri ?? callback.redirectUri,
      scope: options.scope ?? 'openid profile email',
      state,
      nonce,
    };
    if (pkce) {
      params.code_challenge = pkce.codeChallenge;
      params.code_challenge_method = options.method ?? 'S256';
    }
    if (options.prompt) {
      params.prompt = options.prompt;
    }
    return {
      authorizationUrl: makeAuthorizationUrl(config, params),
      state,
      nonce,
      codeVerifier: pkce?.codeVerifier,
    };
  }

  async function startConfidentialFlow(options: {
    authMethod?: 'client_secret_basic' | 'client_secret_post';
    clientName?: string;
    accessTokenTtlSeconds?: number | null;
    idTokenTtlSeconds?: number | null;
    assignments?: Array<{ subjectType: 'all' } | { subjectType: 'user'; userId: string }>;
  } = {}) {
    const authMethod = options.authMethod ?? 'client_secret_basic';
    const seededUser = await seedUser(pool, {
      email: 'alice@example.com',
      displayName: 'Alice Example',
    });
    const seededClient = await seedClient(pool, ctx.encryptionKey, {
      name: options.clientName ?? 'Billing Portal',
      clientType: 'web',
      tokenEndpointAuthMethod: authMethod,
      redirectUris: [callback.redirectUri],
      accessTokenTtlSeconds: options.accessTokenTtlSeconds,
      idTokenTtlSeconds: options.idTokenTtlSeconds,
      ...(options.assignments !== undefined ? { assignments: options.assignments } : {}),
    });
    const config = await discoverOidcClient({
      issuer: baseUrl,
      clientId: seededClient.client.clientId,
      clientSecret: seededClient.rawSecret,
      tokenEndpointAuthMethod: authMethod,
    });
    return { user: seededUser, client: seededClient, config };
  }

  it('completes a confidential client flow with JWT ID/access tokens and self-hosted userinfo', async () => {
    const { user, client, config } = await startConfidentialFlow();
    const auth = await startAuthorization(config);
    const flow = await performLoginFlow({
      browser,
      authorizationUrl: auth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });

    expect(flow.loginPage?.status).toBe(200);
    expect(flow.loginPage?.body).toContain('Billing Portal');
    expect(flow.loginPage?.body).not.toMatch(/同意|授权审批|consent/i);
    const { callbackUrl, flow: completed } = asCompleted(flow);
    expect(completed.loginResponse?.status).toBe(303);
    expect(completed.resumeResponse?.status).toBe(303);
    expect(callbackUrl.origin).toBe(callback.origin);
    expect(callbackUrl.searchParams.get('state')).toBe(auth.state);
    expect(callbackUrl.searchParams.get('code')).toBeTruthy();
    expect(callbackUrl.searchParams.get('error')).toBeNull();
    const received = await callback.waitForCallback(1000);
    expect(received.searchParams.get('code')).toBe(callbackUrl.searchParams.get('code'));

    const ledger = await waitForLedger(user.user.id);

    const tokens = await oidcClient.authorizationCodeGrant(config, callbackUrl, {
      pkceCodeVerifier: auth.codeVerifier,
      expectedState: auth.state,
      expectedNonce: auth.nonce,
    });

    // openid-client normalizes token_type to lowercase as required by RFC 6749 section 7.1.
    expect(tokens.token_type?.toLowerCase()).toBe('bearer');
    expect(tokens.expires_in).toBe(3600);
    expect(tokens.refresh_token).toBeUndefined();
    expect('refresh_token' in tokens).toBe(false);
    expect(tokens.access_token).toBeTruthy();
    expect(tokens.id_token).toBeTruthy();
    expect(tokens.scope?.split(' ').sort()).toEqual(['email', 'openid', 'profile']);

    const jwks = await getLocalJwks();
    const idToken = await jwtVerify(tokens.id_token!, jwks, {
      issuer: baseUrl,
      audience: client.client.clientId,
      algorithms: ['RS256'],
    });
    expect(idToken.payload.iss).toBe(baseUrl);
    expect(idToken.payload.aud).toBe(client.client.clientId);
    expect(idToken.payload.sub).toBe(user.user.id);
    expect(idToken.payload.nonce).toBe(auth.nonce);
    expect(typeof idToken.payload.auth_time).toBe('number');
    expect(idToken.payload.email).toBe(user.email);
    expect(idToken.payload.name).toBe('Alice Example');
    expect(idToken.payload.email_verified).toBe(false);
    expect(idToken.payload.exp! - idToken.payload.iat!).toBe(3600);
    expect(tokens.claims()?.sub).toBe(user.user.id);
    expect(decodeJwt(tokens.id_token!).email).toBe(user.email);

    const accessHeader = decodeProtectedHeader(tokens.access_token);
    expect(accessHeader.alg).toBe('RS256');
    expect(typeof accessHeader.kid).toBe('string');
    expect(tokens.access_token.split('.')).toHaveLength(3);
    const verifiedAccess = await jwtVerify(tokens.access_token, jwks, {
      issuer: baseUrl,
      algorithms: ['RS256'],
    });
    const accessPayload = verifiedAccess.payload;
    expect(accessPayload.iss).toBe(baseUrl);
    expect(accessPayload.aud).toBe(client.client.clientId);
    expect(accessPayload.client_id).toBe(client.client.clientId);
    expect(accessPayload.sub).toBe(user.user.id);
    expect(typeof accessPayload.exp).toBe('number');
    expect(typeof accessPayload.iat).toBe('number');
    expect(accessPayload.exp! - accessPayload.iat!).toBe(3600);
    expect(accessPayload.scope).toBe('openid profile email');
    expect(typeof accessPayload.jti).toBe('string');
    expect(accessPayload.sid).toBe(ledger.provider_uid);
    expect(ledger.user_id).toBe(user.user.id);

    const userinfo = await browser.request(`${baseUrl}/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(userinfo.status).toBe(200);
    expect(userinfo.headers.get('cache-control')).toBe('no-store');
    expect(userinfo.headers.get('content-type')).toMatch(/application\/json/);
    expect(JSON.parse(userinfo.body)).toEqual({
      sub: user.user.id,
      name: 'Alice Example',
      email: 'alice@example.com',
      email_verified: false,
    });

    const postUserinfo = await browser.request(`${baseUrl}/userinfo`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tokens.access_token}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: '',
    });
    expect(postUserinfo.status).toBe(200);
    expect(JSON.parse(postUserinfo.body)).toEqual(JSON.parse(userinfo.body));

    const sdkUserinfo = await oidcClient.fetchUserInfo(config, tokens.access_token, user.user.id);
    expect(sdkUserinfo).toMatchObject({
      sub: user.user.id,
      name: 'Alice Example',
      email: 'alice@example.com',
      email_verified: false,
    });

    await setUserStatus(pool, user.user.id, 'disabled', systemActor);
    const disabledUserinfo = await fetch(`${baseUrl}/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(disabledUserinfo.status).toBe(401);
    expect(disabledUserinfo.headers.get('www-authenticate')).toBe(
      'Bearer error="invalid_token"',
    );
    expect(await disabledUserinfo.json()).toEqual({ error: 'invalid_token' });

    await setUserStatus(pool, user.user.id, 'active', systemActor);
    const reactivated = await fetch(`${baseUrl}/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(reactivated.status).toBe(200);

    await revokeUserSessions(pool, user.user.id, 'test-revoke', systemActor);
    const revokedUserinfo = await fetch(`${baseUrl}/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(revokedUserinfo.status).toBe(401);
    expect(revokedUserinfo.headers.get('www-authenticate')).toBe(
      'Bearer error="invalid_token"',
    );
    expect(await revokedUserinfo.json()).toEqual({ error: 'invalid_token' });
  });

  it('accepts client_secret_post at the token endpoint', async () => {
    const { user, client, config } = await startConfidentialFlow({
      authMethod: 'client_secret_post',
      clientName: 'Post Client',
    });
    const auth = await startAuthorization(config);
    const flow = await performLoginFlow({
      browser,
      authorizationUrl: auth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    const { callbackUrl } = asCompleted(flow);
    const code = callbackUrl.searchParams.get('code')!;
    const tokenRes = await tokenRequest({
      grant_type: 'authorization_code',
      code,
      redirect_uri: callback.redirectUri,
      code_verifier: auth.codeVerifier!,
      client_id: client.client.clientId,
      client_secret: client.rawSecret!,
    });
    expect(tokenRes.status).toBe(200);
    expect(tokenRes.json.token_type).toBe('Bearer');
    expect(tokenRes.json.expires_in).toBe(3600);
    expect(typeof tokenRes.json.access_token).toBe('string');
    expect(typeof tokenRes.json.id_token).toBe('string');
    expect(tokenRes.json.refresh_token).toBeUndefined();
  });

  it('requires S256 PKCE for public clients and rejects missing/plain/wrong verifiers', async () => {
    const seededUser = await seedUser(pool, { email: 'pub@example.com' });
    const seededClient = await seedClient(pool, ctx.encryptionKey, {
      name: 'Public SPA',
      clientType: 'spa',
      redirectUris: [callback.redirectUri],
    });
    expect(seededClient.rawSecret).toBeNull();
    const config = await discoverOidcClient({
      issuer: baseUrl,
      clientId: seededClient.client.clientId,
      tokenEndpointAuthMethod: 'none',
    });

    const noPkce = await startAuthorization(config, { noPkce: true });
    const noPkceRes = await browser.request(noPkce.authorizationUrl);
    expect(noPkceRes.status).toBe(303);
    const noPkceLocation = new URL(noPkceRes.headers.get('location')!, baseUrl);
    expect(noPkceLocation.searchParams.get('error')).toBe('invalid_request');
    expect(noPkceLocation.searchParams.get('code')).toBeNull();

    const plain = await startAuthorization(config, { method: 'plain' });
    const plainRes = await browser.request(plain.authorizationUrl);
    expect(plainRes.status).toBe(303);
    const plainLocation = new URL(plainRes.headers.get('location')!, baseUrl);
    expect(plainLocation.searchParams.get('error')).toBe('invalid_request');
    expect(plainLocation.searchParams.get('code')).toBeNull();

    const auth = await startAuthorization(config);
    const flow = await performLoginFlow({
      browser,
      authorizationUrl: auth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: seededUser.email,
      password: seededUser.password,
    });
    const { callbackUrl } = asCompleted(flow);
    const code = callbackUrl.searchParams.get('code')!;
    expect(code).toBeTruthy();

    const wrongVerifier = await tokenRequest({
      grant_type: 'authorization_code',
      code,
      redirect_uri: callback.redirectUri,
      client_id: seededClient.client.clientId,
      code_verifier: oidcClient.randomPKCECodeVerifier(),
    });
    expect(wrongVerifier.status).toBe(400);
    expect(wrongVerifier.json.error).toBe('invalid_grant');

    const tokens = await oidcClient.authorizationCodeGrant(config, callbackUrl, {
      pkceCodeVerifier: auth.codeVerifier,
      expectedState: auth.state,
      expectedNonce: auth.nonce,
    });
    expect(tokens.access_token).toBeTruthy();
    expect(tokens.id_token).toBeTruthy();
  });

  it('rejects invalid client secrets, unregistered redirect URIs, response_type=token and offline_access', async () => {
    const { client, config } = await startConfidentialFlow();
    const auth = await startAuthorization(config);
    const flow = await performLoginFlow({
      browser,
      authorizationUrl: auth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: 'alice@example.com',
      password: 'Correct-Password-123',
    });
    const { callbackUrl } = asCompleted(flow);
    const code = callbackUrl.searchParams.get('code')!;

    const badSecret = await tokenRequest(
      {
        grant_type: 'authorization_code',
        code,
        redirect_uri: callback.redirectUri,
        code_verifier: auth.codeVerifier!,
      },
      { authorization: basicAuth(client.client.clientId, 'wrong-secret') },
    );
    expect(badSecret.status).toBe(401);
    expect(badSecret.json.error).toBe('invalid_client');
    expect(badSecret.json.access_token).toBeUndefined();

    const pkce = await createPkce();
    const badRedirectUrl = oidcClient.buildAuthorizationUrl(config, {
      redirect_uri: 'https://evil.example/callback',
      scope: 'openid',
      state: 'bad-redirect',
      nonce: 'bad-redirect-nonce',
      code_challenge: pkce.codeChallenge,
      code_challenge_method: 'S256',
    });
    const badRedirect = await browser.request(badRedirectUrl);
    expect(badRedirect.status).toBe(400);
    expect(badRedirect.headers.get('location')).toBeNull();
    expect(badRedirect.body).toContain('invalid_redirect_uri');
    expect(badRedirect.body).not.toContain('>code<');

    const tokenResponseType = new URL('/oauth2/authorize', baseUrl);
    tokenResponseType.search = new URLSearchParams({
      client_id: client.client.clientId,
      redirect_uri: callback.redirectUri,
      response_type: 'token',
      scope: 'openid',
      state: 'token-response',
    }).toString();
    const refreshAttempt = await tokenRequest(
      { grant_type: 'refresh_token', refresh_token: 'dummy-refresh-token' },
      { authorization: basicAuth(client.client.clientId, client.rawSecret!) },
    );
    expect(refreshAttempt.status).toBe(400);
    expect(typeof refreshAttempt.json.error).toBe('string');
    expect(refreshAttempt.json.access_token).toBeUndefined();
    expect(refreshAttempt.json.refresh_token).toBeUndefined();

    const tokenRes = await browser.request(tokenResponseType);
    expect(tokenRes.status).toBe(303);
    const tokenLocation = new URL(tokenRes.headers.get('location')!, baseUrl);
    const tokenFragment = new URLSearchParams(tokenLocation.hash.replace(/^#/, ''));
    expect(tokenFragment.get('error')).toBe('unsupported_response_type');
    expect(tokenFragment.get('access_token')).toBeNull();
    expect(tokenLocation.searchParams.get('code')).toBeNull();
    expect(tokenLocation.searchParams.get('access_token')).toBeNull();

    const offlineAuth = oidcClient.buildAuthorizationUrl(config, {
      redirect_uri: callback.redirectUri,
      scope: 'openid offline_access',
      state: 'offline-state',
      nonce: 'offline-nonce',
      code_challenge: pkce.codeChallenge,
      code_challenge_method: 'S256',
    });
    const offlineRes = await browser.request(offlineAuth);
    expect(offlineRes.status).toBe(303);
    const offlineLocation = new URL(offlineRes.headers.get('location')!, baseUrl);
    expect(offlineLocation.searchParams.get('error')).toBe('invalid_scope');
    expect(offlineLocation.searchParams.get('code')).toBeNull();
  });

  it('rejects authorization code replay and allows only one concurrent exchange', async () => {
    const { user, client, config } = await startConfidentialFlow();
    const auth = await startAuthorization(config);
    const flow = await performLoginFlow({
      browser,
      authorizationUrl: auth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    const { callbackUrl } = asCompleted(flow);
    const code = callbackUrl.searchParams.get('code')!;

    const first = await tokenRequest(
      {
        grant_type: 'authorization_code',
        code,
        redirect_uri: callback.redirectUri,
        code_verifier: auth.codeVerifier!,
      },
      { authorization: basicAuth(client.client.clientId, client.rawSecret!) },
    );
    expect(first.status).toBe(200);
    expect(first.json.access_token).toBeTruthy();

    const replay = await tokenRequest(
      {
        grant_type: 'authorization_code',
        code,
        redirect_uri: callback.redirectUri,
        code_verifier: auth.codeVerifier!,
      },
      { authorization: basicAuth(client.client.clientId, client.rawSecret!) },
    );
    expect(replay.status).toBe(400);
    expect(replay.json.error).toBe('invalid_grant');
    expect(replay.json.access_token).toBeUndefined();
    expect(replay.json.id_token).toBeUndefined();

    const auth2 = await startAuthorization(config);
    const flow2 = await performLoginFlow({
      browser,
      authorizationUrl: auth2.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    const { callbackUrl: callbackUrl2 } = asCompleted(flow2);
    const code2 = callbackUrl2.searchParams.get('code')!;
    const fields = {
      grant_type: 'authorization_code',
      code: code2,
      redirect_uri: callback.redirectUri,
      code_verifier: auth2.codeVerifier!,
    };
    const headers = { authorization: basicAuth(client.client.clientId, client.rawSecret!) };
    const concurrent = await Promise.all([
      tokenRequest(fields, headers),
      tokenRequest(fields, headers),
    ]);
    const successes = concurrent.filter((res) => res.status === 200);
    const failures = concurrent.filter((res) => res.status !== 200);
    expect(successes).toHaveLength(1);
    expect(failures).toHaveLength(1);
    expect(failures[0]!.json.access_token).toBeUndefined();
    expect(failures[0]!.json.id_token).toBeUndefined();
  });

  it('reuses an existing SSO session, forces login with prompt=login, and renders no consent UI', async () => {
    const { user, config } = await startConfidentialFlow();
    const firstAuth = await startAuthorization(config);
    const firstFlow = await performLoginFlow({
      browser,
      authorizationUrl: firstAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    asCompleted(firstFlow);
    await waitForLedger(user.user.id);

    const secondAuth = await startAuthorization(config);
    const secondFlow = await performLoginFlow({
      browser,
      authorizationUrl: secondAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    const secondCompleted = asCompleted(secondFlow);
    expect(secondCompleted.flow.loginPage).toBeUndefined();
    expect(secondFlow.loginResponse).toBeUndefined();
    expect(secondCompleted.callbackUrl.searchParams.get('state')).toBe(secondAuth.state);
    expect(secondCompleted.callbackUrl.searchParams.get('code')).toBeTruthy();

    const forcedAuth = await startAuthorization(config, { prompt: 'login' });
    const forcedRes = await browser.request(forcedAuth.authorizationUrl);
    expect(forcedRes.status).toBe(303);
    const forcedLocation = new URL(forcedRes.headers.get('location')!, baseUrl);
    expect(forcedLocation.pathname).toMatch(/^\/interaction\//);

    const forcedFlow = await performLoginFlow({
      browser,
      authorizationUrl: forcedAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    const forcedCompleted = asCompleted(forcedFlow);
    expect(forcedCompleted.flow.loginPage).toBeDefined();
    expect(forcedCompleted.flow.loginPage?.body).not.toMatch(/同意|授权审批|consent/i);
    expect(forcedCompleted.callbackUrl.searchParams.get('state')).toBe(forcedAuth.state);
  });

  it('returns a 403 denial page without a code or redirect and audits authorization.denied', async () => {
    const { user, client } = await startConfidentialFlow({ assignments: [] });
    const config = await discoverOidcClient({
      issuer: baseUrl,
      clientId: client.client.clientId,
      clientSecret: client.rawSecret,
      tokenEndpointAuthMethod: 'client_secret_basic',
    });
    const auth = await startAuthorization(config);
    const flow = await performLoginFlow({
      browser,
      authorizationUrl: auth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    expect(flow.status).toBe('denied');
    expect(flow.loginResponse?.status).toBe(403);
    expect(flow.loginResponse?.headers.get('location')).toBeNull();
    expect(flow.loginResponse?.body).toContain('无访问权限');
    expect(flow.callbackUrl).toBeUndefined();
    expect(flow.finalResponse).toBeUndefined();

    const authCodeRows = await pool.query(
      `SELECT 1 FROM oidc_models WHERE model = 'AuthorizationCode'`,
    );
    expect(authCodeRows.rowCount).toBe(0);

    const audits = await listAudit(pool, { eventType: 'authorization.denied' });
    expect(audits.total).toBeGreaterThanOrEqual(1);
    const event = audits.items[0]!;
    expect(event.result).toBe('denied');
    expect(event.actorType).toBe('user');
    expect(event.actorId).toBe(user.user.id);
    expect(event.clientId).toBe(client.client.clientId);
    expect(event.metadata.reason).toBe('no_access');
  });

  it('rejects invalid CSRF tokens and uses a uniform login failure message without account disclosure', async () => {
    const { user, config } = await startConfidentialFlow();
    const auth = await startAuthorization(config);
    const initial = await browser.request(auth.authorizationUrl);
    expect(initial.status).toBe(303);
    const interactionUrl = new URL(initial.headers.get('location')!, baseUrl);
    const page = await browser.request(interactionUrl);
    expect(page.status).toBe(200);
    const formMatch = /<form\b[^>]*\baction=["']([^"']+)["']/i.exec(page.body);
    expect(formMatch).not.toBeNull();
    const csrfMatch = /name="_csrf"[^>]*value=["']([^"']*)["']/i.exec(page.body);
    expect(csrfMatch).not.toBeNull();
    const actionUrl = new URL(formMatch![1]!, interactionUrl);
    const validCsrf = csrfMatch![1]!;

    const badCsrf = await browser.postForm(actionUrl, {
      _csrf: 'tampered-token',
      email: user.email,
      password: user.password,
    });
    expect(badCsrf.status).toBe(401);
    expect(badCsrf.headers.get('location')).toBeNull();
    expect(badCsrf.body).toContain('登录失败，请检查邮箱和密码');

    const wrongPassword = await browser.postForm(actionUrl, {
      _csrf: validCsrf,
      email: user.email,
      password: 'Wrong-Password-456',
    });
    expect(wrongPassword.status).toBe(401);
    expect(wrongPassword.headers.get('location')).toBeNull();
    expect(wrongPassword.body).toContain('登录失败，请检查邮箱和密码');

    const unknownEmail = await browser.postForm(actionUrl, {
      _csrf: validCsrf,
      email: 'nobody@example.com',
      password: 'Wrong-Password-456',
    });
    expect(unknownEmail.status).toBe(401);
    expect(unknownEmail.headers.get('location')).toBeNull();
    const wrongPasswordText = /<p class="error"[^>]*>([^<]*)<\/p>/.exec(wrongPassword.body)?.[1];
    const unknownEmailText = /<p class="error"[^>]*>([^<]*)<\/p>/.exec(unknownEmail.body)?.[1];
    expect(wrongPasswordText).toBe('登录失败，请检查邮箱和密码');
    expect(unknownEmailText).toBe(wrongPasswordText);
    expect(unknownEmail.body).not.toContain('nobody@example.com');

    const sessions = await pool.query('SELECT 1 FROM user_sessions');
    expect(sessions.rowCount).toBe(0);
  });

  it('requires login again after the existing SSO session is revoked', async () => {
    const { user, config } = await startConfidentialFlow();
    const firstAuth = await startAuthorization(config);
    const firstFlow = await performLoginFlow({
      browser,
      authorizationUrl: firstAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    asCompleted(firstFlow);
    const ledger = await waitForLedger(user.user.id);

    await revokeUserSessions(pool, user.user.id, 'test-revoke', systemActor);

    const secondAuth = await startAuthorization(config);
    const res = await browser.request(secondAuth.authorizationUrl);
    expect(res.status).toBe(303);
    const location = new URL(res.headers.get('location')!, baseUrl);
    expect(location.pathname).toMatch(/^\/interaction\//);
    expect(location.searchParams.get('code')).toBeNull();
    expect(ledger.provider_uid).toBeTruthy();
  });

  it('rejects existing-session reuse after client access is removed and denies re-login', async () => {
    const { user, client, config } = await startConfidentialFlow();
    const firstAuth = await startAuthorization(config);
    const firstFlow = await performLoginFlow({
      browser,
      authorizationUrl: firstAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    asCompleted(firstFlow);
    await waitForLedger(user.user.id);

    const codesBefore = await pool.query<{ count: number }>(
      `SELECT count(*)::int AS count FROM oidc_models WHERE model = 'AuthorizationCode'`,
    );
    await setClientAssignments(pool, client.client.id, [], systemActor);

    const secondAuth = await startAuthorization(config);
    const secondFlow = await performLoginFlow({
      browser,
      authorizationUrl: secondAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    expect(secondFlow.authResponse.status).toBe(303);
    const authLocation = new URL(secondFlow.authResponse.headers.get('location')!, baseUrl);
    expect(authLocation.pathname).toMatch(/^\/interaction\//);
    expect(authLocation.searchParams.get('code')).toBeNull();
    expect(secondFlow.loginPage).toBeDefined();
    expect(secondFlow.status).toBe('denied');
    expect(secondFlow.loginResponse?.status).toBe(403);
    expect(secondFlow.loginResponse?.headers.get('location')).toBeNull();
    expect(secondFlow.callbackUrl).toBeUndefined();

    const codesAfter = await pool.query<{ count: number }>(
      `SELECT count(*)::int AS count FROM oidc_models WHERE model = 'AuthorizationCode'`,
    );
    expect(codesAfter.rows[0]!.count).toBe(codesBefore.rows[0]!.count);

    const audits = await listAudit(pool, { eventType: 'authorization.denied' });
    expect(audits.total).toBeGreaterThanOrEqual(1);
    expect(audits.items[0]?.actorId).toBe(user.user.id);
    expect(audits.items[0]?.clientId).toBe(client.client.clientId);
  });

  it('requires re-login when the session ledger is idle-expired or absolutely expired', async () => {
    const { user, config } = await startConfidentialFlow();
    const firstAuth = await startAuthorization(config);
    const firstFlow = await performLoginFlow({
      browser,
      authorizationUrl: firstAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    asCompleted(firstFlow);
    const ledger1 = await waitForLedger(user.user.id);

    await pool.query(
      `UPDATE user_sessions
          SET last_seen_at = now() - interval '1801 seconds',
              absolute_expires_at = now() + interval '1 hour'
        WHERE provider_uid = $1`,
      [ledger1.provider_uid],
    );

    const idleAuth = await startAuthorization(config);
    const idleRes = await browser.request(idleAuth.authorizationUrl);
    expect(idleRes.status).toBe(303);
    const idleLocation = new URL(idleRes.headers.get('location')!, baseUrl);
    expect(idleLocation.pathname).toMatch(/^\/interaction\//);
    expect(idleLocation.searchParams.get('code')).toBeNull();

    const idleReloginAuth = await startAuthorization(config);
    const idleFlow = await performLoginFlow({
      browser,
      authorizationUrl: idleReloginAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    const idleCompleted = asCompleted(idleFlow);
    expect(idleCompleted.flow.loginPage).toBeDefined();
    expect(idleCompleted.callbackUrl.searchParams.get('code')).toBeTruthy();
    const ledger2 = await waitFor(async () => {
      const result = await pool.query<SessionLedgerRow>(
        `SELECT id, user_id, provider_uid, revoked_at
           FROM user_sessions
          WHERE user_id = $1 AND provider_uid <> $2
          ORDER BY created_at DESC
          LIMIT 1`,
        [user.user.id, ledger1.provider_uid],
      );
      return result.rows[0] ?? null;
    });
    expect(ledger2.revoked_at).toBeNull();
    const revokedOld = await pool.query<{ revoked_at: Date | null; revoke_reason: string | null }>(
      `SELECT revoked_at, revoke_reason FROM user_sessions WHERE provider_uid = $1`,
      [ledger1.provider_uid],
    );
    expect(revokedOld.rows[0]?.revoked_at).toBeTruthy();
    expect(revokedOld.rows[0]?.revoke_reason).toBe('relogin');

    await pool.query(
      `UPDATE user_sessions
          SET absolute_expires_at = now() - interval '1 second',
              last_seen_at = now()
        WHERE provider_uid = $1`,
      [ledger2.provider_uid],
    );
    const absoluteAuth = await startAuthorization(config);
    const absoluteRes = await browser.request(absoluteAuth.authorizationUrl);
    expect(absoluteRes.status).toBe(303);
    const absoluteLocation = new URL(absoluteRes.headers.get('location')!, baseUrl);
    expect(absoluteLocation.pathname).toMatch(/^\/interaction\//);
    expect(absoluteLocation.searchParams.get('code')).toBeNull();

    const absoluteReloginAuth = await startAuthorization(config);
    const absoluteFlow = await performLoginFlow({
      browser,
      authorizationUrl: absoluteReloginAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    const absoluteCompleted = asCompleted(absoluteFlow);
    expect(absoluteCompleted.flow.loginPage).toBeDefined();
    expect(absoluteCompleted.callbackUrl.searchParams.get('code')).toBeTruthy();
    const ledger3 = await waitFor(async () => {
      const result = await pool.query<SessionLedgerRow>(
        `SELECT id, user_id, provider_uid, revoked_at
           FROM user_sessions
          WHERE user_id = $1
            AND provider_uid NOT IN ($2, $3)
          ORDER BY created_at DESC
          LIMIT 1`,
        [user.user.id, ledger1.provider_uid, ledger2.provider_uid],
      );
      return result.rows[0] ?? null;
    });
    expect(ledger3.provider_uid).not.toBe(ledger2.provider_uid);
    expect(ledger3.revoked_at).toBeNull();
  });

  it('sends a disabled user with an existing session back to login instead of crashing', async () => {
    const { user, config } = await startConfidentialFlow();
    const firstAuth = await startAuthorization(config);
    const firstFlow = await performLoginFlow({
      browser,
      authorizationUrl: firstAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: user.email,
      password: user.password,
    });
    asCompleted(firstFlow);
    await waitForLedger(user.user.id);

    await setUserStatus(pool, user.user.id, 'disabled', systemActor);

    const secondAuth = await startAuthorization(config);
    const res = await browser.request(secondAuth.authorizationUrl);
    expect(res.status).toBe(303);
    const location = new URL(res.headers.get('location')!, baseUrl);
    expect(location.pathname).toMatch(/^\/interaction\//);
    expect(location.searchParams.get('code')).toBeNull();

    const page = await browser.request(location);
    expect(page.status).toBe(200);
    const form = parseLoginForm(page.body);
    const action = new URL(form.action, location);
    const post = await browser.postForm(action, {
      _csrf: form.csrf,
      email: user.email,
      password: user.password,
    });
    expect(post.status).toBe(401);
    expect(post.headers.get('location')).toBeNull();
    expect(post.body).toContain('登录失败，请检查邮箱和密码');
  });

  it('completes prompt=login with a different account without 404 or 500', async () => {
    const userA = await seedUser(pool, { email: 'user-a@example.com', displayName: 'User A' });
    const userB = await seedUser(pool, { email: 'user-b@example.com', displayName: 'User B' });
    const seededClient = await seedClient(pool, ctx.encryptionKey, {
      name: 'Dual Account Client',
      clientType: 'web',
      tokenEndpointAuthMethod: 'client_secret_basic',
      redirectUris: [callback.redirectUri],
      allowedScopes: ['openid', 'profile', 'email'],
    });
    const config = await discoverOidcClient({
      issuer: baseUrl,
      clientId: seededClient.client.clientId,
      clientSecret: seededClient.rawSecret,
      tokenEndpointAuthMethod: 'client_secret_basic',
    });

    const firstAuth = await startAuthorization(config);
    const firstFlow = await performLoginFlow({
      browser,
      authorizationUrl: firstAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: userA.email,
      password: userA.password,
    });
    asCompleted(firstFlow);
    const ledgerA = await waitForLedger(userA.user.id);

    const switchAuth = await startAuthorization(config, { prompt: 'login' });
    const switchFlow = await performLoginFlow({
      browser,
      authorizationUrl: switchAuth.authorizationUrl,
      redirectUri: callback.redirectUri,
      email: userB.email,
      password: userB.password,
    });
    const switchCompleted = asCompleted(switchFlow);
    expect(switchCompleted.flow.loginPage).toBeDefined();
    expect(switchCompleted.callbackUrl.searchParams.get('code')).toBeTruthy();
    expect(switchCompleted.callbackUrl.searchParams.get('state')).toBe(switchAuth.state);

    const ledgerB = await waitForLedger(userB.user.id);
    expect(ledgerB.provider_uid).not.toBe(ledgerA.provider_uid);
    const oldLedger = await pool.query<{ revoked_at: Date | null; revoke_reason: string | null }>(
      `SELECT revoked_at, revoke_reason FROM user_sessions WHERE provider_uid = $1`,
      [ledgerA.provider_uid],
    );
    expect(oldLedger.rows[0]?.revoked_at).toBeTruthy();
    expect(oldLedger.rows[0]?.revoke_reason).toBe('relogin');

    const tokens = await oidcClient.authorizationCodeGrant(config, switchCompleted.callbackUrl, {
      pkceCodeVerifier: switchAuth.codeVerifier,
      expectedState: switchAuth.state,
      expectedNonce: switchAuth.nonce,
    });
    const claims = decodeJwt(tokens.id_token!);
    expect(claims.sub).toBe(userB.user.id);
    expect(claims.name).toBe('User B');
    const userinfo = await browser.request(`${baseUrl}/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(userinfo.status).toBe(200);
    expect(JSON.parse(userinfo.body)).toMatchObject({ sub: userB.user.id, name: 'User B' });
  });

  it('honors per-client token TTL overrides, invalidates client cache, and reloads settings', async () => {
    const user = await seedUser(pool, { email: 'ttl@example.com' });
    const overrideClient = await seedClient(pool, ctx.encryptionKey, {
      name: 'Override Client',
      clientType: 'web',
      redirectUris: [callback.redirectUri],
      accessTokenTtlSeconds: 1800,
      idTokenTtlSeconds: 1200,
    });
    const defaultClient = await seedClient(pool, ctx.encryptionKey, {
      name: 'Default Client',
      clientType: 'web',
      redirectUris: [callback.redirectUri],
    });

    const exchange = async (seeded: {
      client: ClientRecord;
      rawSecret: string | null;
    }): Promise<{ expires_in?: number; idDelta?: number; id_token?: string; access_token: string }> => {
      const clientConfig = await discoverOidcClient({
        issuer: baseUrl,
        clientId: seeded.client.clientId,
        clientSecret: seeded.rawSecret,
        tokenEndpointAuthMethod: 'client_secret_basic',
      });
      const auth = await startAuthorization(clientConfig);
      const flow = await performLoginFlow({
        browser,
        authorizationUrl: auth.authorizationUrl,
        redirectUri: callback.redirectUri,
        email: user.email,
        password: user.password,
      });
      const { callbackUrl } = asCompleted(flow);
      const tokens = await oidcClient.authorizationCodeGrant(clientConfig, callbackUrl, {
        pkceCodeVerifier: auth.codeVerifier,
        expectedState: auth.state,
        expectedNonce: auth.nonce,
      });
      const idClaims = decodeJwt(tokens.id_token!);
      return {
        expires_in: tokens.expires_in,
        idDelta: idClaims.exp! - idClaims.iat!,
        id_token: tokens.id_token,
        access_token: tokens.access_token,
      };
    };

    const overrideTokens = await exchange(overrideClient);
    expect(overrideTokens.expires_in).toBe(1800);
    expect(overrideTokens.idDelta).toBe(1200);

    const defaultTokens = await exchange(defaultClient);
    expect(defaultTokens.expires_in).toBe(3600);
    expect(defaultTokens.idDelta).toBe(3600);

    await updateClient(
      pool,
      overrideClient.client.id,
      { accessTokenTtlSeconds: 900, idTokenTtlSeconds: 600 },
      systemActor,
    );
    ctx.runtime.invalidateClient(overrideClient.client.clientId);
    const invalidatedTokens = await exchange(overrideClient);
    expect(invalidatedTokens.expires_in).toBe(900);
    expect(invalidatedTokens.idDelta).toBe(600);

    await updateSettings(pool, { accessTokenTtlSeconds: 7200, idTokenTtlSeconds: 5400 });
    await ctx.runtime.reloadSettings();
    const reloadedTokens = await exchange(defaultClient);
    expect(reloadedTokens.expires_in).toBe(7200);
    expect(reloadedTokens.idDelta).toBe(5400);
  });

  it('serves health and interaction routes alongside OIDC and exposes public-client CORS', async () => {
    const spaOrigin = `${callback.origin}`;
    const seededUser = await seedUser(pool, {
      email: 'cors2@example.com',
      displayName: 'CORS User',
    });
    const spa = await seedClient(pool, ctx.encryptionKey, {
      name: 'CORS SPA',
      clientType: 'spa',
      redirectUris: [`${spaOrigin}/cb`],
    });
    const config = await discoverOidcClient({
      issuer: baseUrl,
      clientId: spa.client.clientId,
      tokenEndpointAuthMethod: 'none',
    });
    const auth = await startAuthorization(config, { redirectUri: `${spaOrigin}/cb` });
    const flow = await performLoginFlow({
      browser,
      authorizationUrl: auth.authorizationUrl,
      redirectUri: `${spaOrigin}/cb`,
      email: seededUser.email,
      password: seededUser.password,
    });
    const { callbackUrl } = asCompleted(flow);
    const tokens = await oidcClient.authorizationCodeGrant(config, callbackUrl, {
      pkceCodeVerifier: auth.codeVerifier,
      expectedState: auth.state,
      expectedNonce: auth.nonce,
    });

    const health = await browser.request(`${baseUrl}/health/live`);
    expect(health.status).toBe(200);
    expect(JSON.parse(health.body)).toEqual({ status: 'ok' });

    const allowedPreflight = await fetch(`${baseUrl}/userinfo`, {
      method: 'OPTIONS',
      headers: {
        origin: spaOrigin,
        'access-control-request-method': 'GET',
        'access-control-request-headers': 'Authorization, Content-Type',
      },
    });
    expect(allowedPreflight.status).toBe(204);
    expect(allowedPreflight.headers.get('access-control-allow-origin')).toBe(spaOrigin);
    expect(allowedPreflight.headers.get('access-control-allow-methods')).toBe('GET, POST');
    expect(allowedPreflight.headers.get('access-control-allow-headers')).toBe(
      'Authorization, Content-Type',
    );
    expect(allowedPreflight.headers.get('access-control-allow-credentials')).toBeNull();

    const allowedGet = await fetch(`${baseUrl}/userinfo`, {
      headers: {
        origin: spaOrigin,
        authorization: `Bearer ${tokens.access_token}`,
      },
    });
    expect(allowedGet.status).toBe(200);
    expect(allowedGet.headers.get('access-control-allow-origin')).toBe(spaOrigin);
    expect(allowedGet.headers.get('access-control-allow-credentials')).toBeNull();

    const disallowedOrigin = 'https://evil.example.com';
    const deniedPreflight = await fetch(`${baseUrl}/userinfo`, {
      method: 'OPTIONS',
      headers: {
        origin: disallowedOrigin,
        'access-control-request-method': 'GET',
      },
    });
    expect(deniedPreflight.headers.get('access-control-allow-origin')).toBeNull();
    expect(deniedPreflight.headers.get('access-control-allow-methods')).toBeNull();
    const deniedGet = await fetch(`${baseUrl}/userinfo`, {
      headers: {
        origin: disallowedOrigin,
        authorization: `Bearer ${tokens.access_token}`,
      },
    });
    expect(deniedGet.status).toBe(200);
    expect(deniedGet.headers.get('access-control-allow-origin')).toBeNull();

    const noToken = await fetch(`${baseUrl}/userinfo`);
    expect(noToken.status).toBe(401);
    expect(noToken.headers.get('www-authenticate')).toBe('Bearer error="invalid_token"');
    expect(await noToken.json()).toEqual({ error: 'invalid_token' });

    const badToken = await fetch(`${baseUrl}/userinfo`, {
      headers: { authorization: 'Bearer not-a-jwt' },
    });
    expect(badToken.status).toBe(401);
    expect(await badToken.json()).toEqual({ error: 'invalid_token' });

    const queryToken = await fetch(`${baseUrl}/userinfo?access_token=${tokens.access_token}`);
    expect(queryToken.status).toBe(401);
  });

  it('marks provider cookies Secure under HTTPS issuers and omits Secure for HTTP test mode', async () => {
    const httpsCtx = await createTestApp(pool, { ISSUER: 'https://idp.test' });
    apps.push(httpsCtx.app);
    const httpsBrowser = new TestBrowser(createInjectFetch(httpsCtx.app));
    const user = await seedUser(pool, { email: 'cookie@example.com' });
    const client = await seedClient(pool, httpsCtx.encryptionKey, {
      name: 'HTTPS Client',
      clientType: 'web',
      redirectUris: ['https://client.example.com/callback'],
    });

    const authUrl = new URL('/oauth2/authorize', 'https://idp.test');
    const state = `state-${randomUUID()}`;
    const nonce = `nonce-${randomUUID()}`;
    const pkce = await createPkce();
    authUrl.search = new URLSearchParams({
      client_id: client.client.clientId,
      redirect_uri: 'https://client.example.com/callback',
      response_type: 'code',
      scope: 'openid profile email',
      state,
      nonce,
      code_challenge: pkce.codeChallenge,
      code_challenge_method: 'S256',
    }).toString();
    const authorizeRes = await httpsBrowser.request(authUrl);
    expect(authorizeRes.status).toBe(303);
    const interactionLocation = authorizeRes.headers.get('location')!;
    const interactionCookies = httpsBrowser.jar
      .list()
      .filter((cookie) => cookie.name.startsWith('_interaction'));
    expect(interactionCookies.length).toBeGreaterThanOrEqual(1);
    for (const cookie of interactionCookies) {
      expect(cookie.httpOnly).toBe(true);
      expect(cookie.sameSite).toBe('lax');
      expect(cookie.secure).toBe(true);
    }

    const interactionUrl = new URL(interactionLocation, 'https://idp.test');
    const page = await httpsBrowser.request(interactionUrl);
    expect(page.status).toBe(200);
    const form = /<form\b[^>]*\baction=["']([^"']+)["']/i.exec(page.body)!;
    const csrfInput = /name="_csrf"[^>]*value="([^"]*)"/.exec(page.body)!;
    const actionUrl = new URL(form[1]!, interactionUrl);
    const loginRes = await httpsBrowser.postForm(actionUrl, {
      _csrf: csrfInput[1]!,
      email: user.email,
      password: user.password,
    });
    expect(loginRes.status).toBe(303);
    const csrfCookie = httpsBrowser.jar.list().find((cookie) => cookie.name === 'sso_csrf');
    expect(csrfCookie).toBeDefined();
    expect(csrfCookie?.httpOnly).toBe(true);
    expect(csrfCookie?.sameSite).toBe('lax');
    expect(csrfCookie?.secure).toBe(true);

    const resumeUrl = new URL(loginRes.headers.get('location')!, actionUrl);
    const resumeRes = await httpsBrowser.request(resumeUrl);
    expect(resumeRes.status).toBe(303);
    const sessionCookie = httpsBrowser.jar.list().find((cookie) => cookie.name === '_session');
    expect(sessionCookie).toBeDefined();
    expect(sessionCookie?.httpOnly).toBe(true);
    expect(sessionCookie?.sameSite).toBe('lax');
    expect(sessionCookie?.secure).toBe(true);
    const callbackLocation = new URL(resumeRes.headers.get('location')!, resumeUrl);
    expect(callbackLocation.searchParams.get('state')).toBe(state);
    expect(callbackLocation.searchParams.get('code')).toBeTruthy();

    const httpCtx = await createTestApp(pool, {
      ISSUER: 'http://127.0.0.1:8080',
      ALLOW_INSECURE_HTTP: 'true',
    });
    apps.push(httpCtx.app);
    const httpBrowser = new TestBrowser(createInjectFetch(httpCtx.app));
    const httpClient = await seedClient(pool, httpCtx.encryptionKey, {
      name: 'HTTP Client',
      clientType: 'web',
      redirectUris: ['http://client.example.com/callback'],
    });
    const httpAuthUrl = new URL('/oauth2/authorize', 'http://127.0.0.1:8080');
    const httpPkce = await createPkce();
    httpAuthUrl.search = new URLSearchParams({
      client_id: httpClient.client.clientId,
      redirect_uri: 'http://client.example.com/callback',
      response_type: 'code',
      scope: 'openid profile email',
      state: 'http-state',
      nonce: 'http-nonce',
      code_challenge: httpPkce.codeChallenge,
      code_challenge_method: 'S256',
    }).toString();
    const httpAuthorizeRes = await httpBrowser.request(httpAuthUrl);
    expect(httpAuthorizeRes.status).toBe(303);
    const httpInteractionCookies = httpBrowser.jar
      .list()
      .filter((cookie) => cookie.name.startsWith('_interaction'));
    expect(httpInteractionCookies.length).toBeGreaterThanOrEqual(1);
    for (const cookie of httpInteractionCookies) {
      expect(cookie.httpOnly).toBe(true);
      expect(cookie.sameSite).toBe('lax');
      expect(cookie.secure).toBe(false);
    }
    const httpInteractionUrl = new URL(
      httpAuthorizeRes.headers.get('location')!,
      'http://127.0.0.1:8080',
    );
    const httpPage = await httpBrowser.request(httpInteractionUrl);
    expect(httpPage.status).toBe(200);
    const httpForm = /<form\b[^>]*\baction=["']([^"']+)["']/i.exec(httpPage.body)!;
    const httpCsrf = /name="_csrf"[^>]*value="([^"]*)"/.exec(httpPage.body)!;
    const httpActionUrl = new URL(httpForm[1]!, httpInteractionUrl);
    const httpLoginRes = await httpBrowser.postForm(httpActionUrl, {
      _csrf: httpCsrf[1]!,
      email: user.email,
      password: user.password,
    });
    expect(httpLoginRes.status).toBe(303);
    const httpCsrfCookie = httpBrowser.jar.list().find((cookie) => cookie.name === 'sso_csrf');
    expect(httpCsrfCookie?.secure).toBe(false);
    const httpResumeUrl = new URL(httpLoginRes.headers.get('location')!, httpActionUrl);
    const httpResumeRes = await httpBrowser.request(httpResumeUrl);
    expect(httpResumeRes.status).toBe(303);
    const httpSessionCookie = httpBrowser.jar.list().find((cookie) => cookie.name === '_session');
    expect(httpSessionCookie).toBeDefined();
    expect(httpSessionCookie?.httpOnly).toBe(true);
    expect(httpSessionCookie?.sameSite).toBe('lax');
    expect(httpSessionCookie?.secure).toBe(false);
  });
});
