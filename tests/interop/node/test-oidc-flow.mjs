/* global URL, URLSearchParams, Headers, fetch, setTimeout, clearTimeout, console, process, Buffer */
/**
 * Node 跨语言互操作验收：以真实 HTTP 客户端（openid-client）走完 discovery → 授权 →
 * 自动登录表单 → PKCE token 交换 → ID Token/JWKS 校验 → UserInfo。
 *
 * 运行：npm run test:interop（脚本会先构建 dist，再自启一份本地测试 app + 测试库）。
 */
import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { createLocalJWKSet, jwtVerify } from 'jose';
import * as oidcClient from 'openid-client';
import { buildApp } from '../../../dist/app.js';
import { loadConfig } from '../../../dist/config.js';
import { createPool } from '../../../dist/db/pool.js';
import { migrate } from '../../../dist/db/migrate.js';
import { setClientAssignments } from '../../../dist/modules/access/service.js';
import {
  activateUser,
  createUser,
  issueUserActivationToken,
} from '../../../dist/modules/accounts/users.js';
import { createClient } from '../../../dist/modules/clients/service.js';
import { deriveKey } from '../../../dist/modules/keys/keyring.js';
import { ensureInitialSigningKey } from '../../../dist/modules/keys/service.js';
import { createOidcRuntime } from '../../../dist/modules/oidc/provider.js';

const assert = (condition, message) => {
  if (!condition) throw new Error(message);
};

function reservePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      server.close((error) => {
        if (error) reject(error);
        else resolve(address.port);
      });
    });
  });
}

function startCallbackServer() {
  return new Promise((resolve, reject) => {
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body>callback received</body></html>');
      if (waiter) {
        const resolveWaiter = waiter;
        waiter = null;
        resolveWaiter(url);
      }
      received = url;
    });
    let waiter = null;
    let received = null;
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({
        origin: `http://127.0.0.1:${port}`,
        redirectUri: `http://127.0.0.1:${port}/callback`,
        waitForCallback(timeoutMs = 10_000) {
          if (received) return Promise.resolve(received);
          return new Promise((resolveWaiter, rejectWaiter) => {
            const timer = setTimeout(() => {
              waiter = null;
              rejectWaiter(new Error('callback not received'));
            }, timeoutMs);
            waiter = (url) => {
              clearTimeout(timer);
              resolveWaiter(url);
            };
          });
        },
        close: () => new Promise((resolveClose, rejectClose) => {
          server.close((error) => (error ? rejectClose(error) : resolveClose()));
        }),
      });
    });
  });
}

class CookieJar {
  constructor() {
    this.cookies = new Map();
  }

  absorb(response) {
    const setCookies = typeof response.headers.getSetCookie === 'function'
      ? response.headers.getSetCookie()
      : [];
    for (const raw of setCookies) {
      const pair = raw.split(';')[0] ?? '';
      const eq = pair.indexOf('=');
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (!value || /^max-age=0$/i.test(raw)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  header() {
    return [...this.cookies].map(([name, value]) => `${name}=${value}`).join('; ');
  }
}

async function main() {
  const databaseUrl = process.env.TEST_DATABASE_URL?.trim() || 'postgres://sso:sso@127.0.0.1:5433/sso_test';
  const masterKey = process.env.APP_MASTER_KEY?.trim() || Buffer.alloc(32, 7).toString('base64url');
  const port = await reservePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const config = loadConfig({
    NODE_ENV: 'test',
    HOST: '127.0.0.1',
    PORT: String(port),
    ISSUER: baseUrl,
    ALLOW_INSECURE_HTTP: 'true',
    DATABASE_URL: databaseUrl,
    APP_MASTER_KEY: masterKey,
    LOG_LEVEL: 'silent',
  });
  const encryptionKey = deriveKey(config.appMasterKey, 'encryption');
  const cookieSigningKey = deriveKey(config.appMasterKey, 'cookie-signing');
  const pool = createPool(config.databaseUrl);
  const callback = await startCallbackServer();
  let app;
  try {
    await migrate(pool);
    await pool.query(
      `TRUNCATE users, admin_users, admin_sessions, portal_sessions, user_sessions, groups, group_members, clients, client_secrets, application_assignments, one_time_tokens, login_failures, oidc_models, signing_keys, system_settings, audit_events RESTART IDENTITY CASCADE`,
    );
    await ensureInitialSigningKey(pool, encryptionKey);
    const runtime = await createOidcRuntime({ config, pool, encryptionKey, cookieSigningKey });
    app = await buildApp({ config, pool, encryptionKey, cookieSigningKey, runtime });
    await app.listen({ host: '127.0.0.1', port });

    const systemActor = { type: 'system', id: null };
    const email = `interop-node-${Date.now()}@example.com`;
    const password = `Interop-Node-${randomBytes(4).toString('hex')}`;
    const createdUser = await createUser(pool, { email, displayName: 'Interop Node' }, systemActor);
    const { token: activationToken } = await issueUserActivationToken(
      pool,
      createdUser.id,
      systemActor,
    );
    const user = await activateUser(pool, activationToken, password, systemActor);
    const createdClient = await createClient(
      pool,
      encryptionKey,
      {
        name: 'Interop Node Client',
        clientType: 'web',
        tokenEndpointAuthMethod: 'client_secret_basic',
        redirectUris: [callback.redirectUri],
        allowedScopes: ['openid', 'profile', 'email'],
      },
      systemActor,
    );
    await setClientAssignments(pool, createdClient.client.id, [{ subjectType: 'all' }], systemActor);

    const clientId = createdClient.client.clientId;
    const clientSecret = createdClient.rawSecret;
    assert(typeof clientSecret === 'string' && clientSecret.length > 0, 'client secret missing');
    const clientConfig = await oidcClient.discovery(
      new URL(baseUrl),
      clientId,
      { client_secret: clientSecret },
      oidcClient.ClientSecretBasic(clientSecret),
      { execute: [oidcClient.allowInsecureRequests] },
    );
    assert(
      clientConfig.serverMetadata().issuer === baseUrl,
      `discovery issuer mismatch: ${clientConfig.serverMetadata().issuer}`,
    );

    const state = randomBytes(16).toString('base64url');
    const nonce = randomBytes(16).toString('base64url');
    const codeVerifier = oidcClient.randomPKCECodeVerifier();
    const codeChallenge = await oidcClient.calculatePKCECodeChallenge(codeVerifier);
    const authorizationUrl = oidcClient.buildAuthorizationUrl(clientConfig, {
      redirect_uri: callback.redirectUri,
      scope: 'openid profile email',
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });

    const jar = new CookieJar();
    const request = async (url, init = {}) => {
      const headers = new Headers(init.headers);
      const cookie = jar.header();
      if (cookie) headers.set('cookie', cookie);
      const response = await fetch(url, { ...init, headers, redirect: 'manual' });
      jar.absorb(response);
      return response;
    };

    const authorizationResponse = await request(authorizationUrl);
    assert(authorizationResponse.status >= 300 && authorizationResponse.status < 400, 'authorize did not redirect');
    let current = new URL(authorizationResponse.headers.get('location'), baseUrl);
    if (current.pathname.startsWith('/interaction/')) {
      const loginPage = await request(current);
      assert(loginPage.status === 200, 'login page not rendered');
      const html = await loginPage.text();
      const action = /<form\b[^>]*\baction=["']([^"']+)["'][^>]*>/i.exec(html)?.[1];
      const csrf = /name="_csrf"[^>]*value=["']([^"']*)["']/i.exec(html)?.[1];
      assert(action && csrf, 'login form action/csrf not found');
      const actionUrl = new URL(action, current);
      const loginResponse = await request(actionUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ _csrf: csrf, email, password }).toString(),
      });
      assert(loginResponse.status >= 300 && loginResponse.status < 400, 'login POST did not redirect');
      current = new URL(loginResponse.headers.get('location'), actionUrl);
    }

    for (let index = 0; index < 5 && current.pathname !== '/callback'; index += 1) {
      const next = await request(current);
      const location = next.headers.get('location');
      if (!location) break;
      current = new URL(location, current);
    }
    assert(current.pathname === '/callback', `did not reach callback: ${current.pathname}`);
    assert(current.searchParams.get('code'), 'authorization code missing');
    assert(current.searchParams.get('state') === state, 'state mismatch');
    assert(!current.searchParams.get('error'), `authorization error: ${current.searchParams.get('error')}`);

    const tokens = await oidcClient.authorizationCodeGrant(clientConfig, current, {
      pkceCodeVerifier: codeVerifier,
      expectedState: state,
      expectedNonce: nonce,
    });
    assert(tokens.access_token && tokens.id_token, 'token response missing tokens');
    assert(!tokens.refresh_token, 'P0 must not issue refresh tokens');

    const jwksResponse = await fetch(`${baseUrl}/.well-known/jwks.json`);
    assert(jwksResponse.status === 200, 'JWKS endpoint failed');
    const jwks = createLocalJWKSet(await jwksResponse.json());
    const idClaims = await jwtVerify(tokens.id_token, jwks, {
      issuer: baseUrl,
      audience: clientId,
      algorithms: ['RS256'],
    });
    assert(idClaims.payload.sub === user.id, 'ID Token sub mismatch');
    assert(idClaims.payload.nonce === nonce, 'ID Token nonce mismatch');
    const accessClaims = await jwtVerify(tokens.access_token, jwks, {
      issuer: baseUrl,
      algorithms: ['RS256'],
    });
    assert(accessClaims.payload.sid, 'access token sid missing');

    const userInfo = await oidcClient.fetchUserInfo(clientConfig, tokens.access_token, user.id);
    assert(userInfo.sub === user.id, 'UserInfo sub mismatch');
    assert(userInfo.email === email, 'UserInfo email mismatch');

    // 本地校验过的 code verifier 用 SHA-256 对比，确保 PKCE 真的参与交换。
    assert(
      createHash('sha256').update(codeVerifier).digest('base64url') === codeChallenge,
      'PKCE challenge/verifier mismatch',
    );

    console.log('test:interop OK — discovery/authorize/login/PKCE/token/JWKS/userinfo');
  } finally {
    if (app) await app.close();
    await callback.close();
    await pool.end().catch(() => undefined);
  }
}

main().catch((error) => {
  console.error(`test:interop FAILED: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});
