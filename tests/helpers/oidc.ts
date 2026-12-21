import { randomUUID } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import * as oidcClient from 'openid-client';
import type { Pool } from 'pg';
import type { AppConfig } from '../../src/config.js';
import type {
  AssignmentInput,
} from '../../src/modules/access/service.js';
import { setClientAssignments } from '../../src/modules/access/service.js';
import type { AuditActor } from '../../src/modules/audit/service.js';
import {
  activateUser,
  createUser,
  getUserById,
  issueUserActivationToken,
  type User,
} from '../../src/modules/accounts/users.js';
import {
  createClient,
  type ClientRecord,
  type ClientType,
  type Scope,
  type TokenEndpointAuthMethod,
} from '../../src/modules/clients/service.js';

const systemActor: AuditActor = { type: 'system', id: null };

export async function waitFor<T>(
  predicate: () => Promise<T | null | undefined | false> | T | null | undefined | false,
  options: { timeoutMs?: number; intervalMs?: number } = {},
): Promise<T> {
  const timeoutMs = options.timeoutMs ?? 5000;
  const intervalMs = options.intervalMs ?? 25;
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      const value = await predicate();
      if (value) {
        return value;
      }
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  const suffix = lastError instanceof Error ? `: ${lastError.message}` : '';
  throw new Error(`waitFor timed out after ${timeoutMs}ms${suffix}`);
}

export interface SeedUserOptions {
  email?: string;
  displayName?: string;
  password?: string;
  emailVerified?: boolean;
}

export interface SeededUser {
  user: User;
  password: string;
  email: string;
}

export async function seedUser(
  pool: Pool,
  options: SeedUserOptions = {},
): Promise<SeededUser> {
  const email = options.email ?? `user-${randomUUID()}@example.com`;
  const password = options.password ?? 'Correct-Password-123';
  const created = await createUser(
    pool,
    { email, displayName: options.displayName ?? 'Test User' },
    systemActor,
  );
  const { token } = await issueUserActivationToken(pool, created.id, systemActor);
  let user = await activateUser(pool, token, password, systemActor);
  if (options.emailVerified) {
    await pool.query('UPDATE users SET email_verified = true WHERE id = $1', [user.id]);
    const refreshed = await getUserById(pool, user.id);
    if (refreshed) {
      user = refreshed;
    }
  }
  return { user, password, email };
}

export interface SeedClientOptions {
  name?: string;
  clientType?: ClientType;
  tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
  redirectUris?: string[];
  allowedScopes?: Scope[];
  accessTokenTtlSeconds?: number | null;
  idTokenTtlSeconds?: number | null;
  assignments?: AssignmentInput[];
}

export interface SeededClient {
  client: ClientRecord;
  rawSecret: string | null;
  redirectUri: string;
}

export async function seedClient(
  pool: Pool,
  encryptionKey: Buffer,
  options: SeedClientOptions = {},
): Promise<SeededClient> {
  const redirectUris = options.redirectUris ?? ['https://client.example.com/callback'];
  const created = await createClient(
    pool,
    encryptionKey,
    {
      name: options.name ?? 'Test Client',
      clientType: options.clientType ?? 'web',
      redirectUris,
      allowedScopes: options.allowedScopes ?? ['openid', 'profile', 'email'],
      tokenEndpointAuthMethod: options.tokenEndpointAuthMethod,
      accessTokenTtlSeconds: options.accessTokenTtlSeconds,
      idTokenTtlSeconds: options.idTokenTtlSeconds,
    },
    systemActor,
  );
  const assignments = options.assignments ?? [{ subjectType: 'all' as const }];
  await setClientAssignments(pool, created.client.id, assignments, systemActor);
  return {
    client: created.client,
    rawSecret: created.rawSecret,
    redirectUri: redirectUris[0]!,
  };
}

export async function discoverOidcClient(params: {
  issuer: string;
  clientId: string;
  clientSecret?: string | null;
  tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
}): Promise<oidcClient.Configuration> {
  const server = new URL(params.issuer);
  const method =
    params.tokenEndpointAuthMethod ??
    (params.clientSecret ? 'client_secret_basic' : 'none');
  let clientAuth: oidcClient.ClientAuth;
  if (method === 'client_secret_post') {
    clientAuth = oidcClient.ClientSecretPost(params.clientSecret ?? undefined);
  } else if (method === 'none') {
    clientAuth = oidcClient.None();
  } else {
    clientAuth = oidcClient.ClientSecretBasic(params.clientSecret ?? undefined);
  }
  const metadata = method === 'none' ? undefined : { client_secret: params.clientSecret ?? '' };
  return oidcClient.discovery(server, params.clientId, metadata, clientAuth, {
    execute: [oidcClient.allowInsecureRequests],
  });
}

export interface CookieEntry {
  name: string;
  value: string;
  path: string;
  host: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
}

function parseSetCookie(header: string, requestUrl: URL): CookieEntry | null {
  const [pair, ...attributes] = header.split(';');
  if (!pair) return null;
  const eq = pair.indexOf('=');
  if (eq <= 0) return null;
  const name = pair.slice(0, eq).trim();
  const value = pair.slice(eq + 1).trim();
  let path = defaultCookiePath(requestUrl.pathname);
  let host = requestUrl.hostname.toLowerCase();
  let secure = false;
  let httpOnly = false;
  let sameSite: string | null = null;
  for (const attribute of attributes) {
    const trimmed = attribute.trim();
    if (!trimmed) continue;
    const attrEq = trimmed.indexOf('=');
    const key = (attrEq === -1 ? trimmed : trimmed.slice(0, attrEq)).trim().toLowerCase();
    const attrValue = attrEq === -1 ? '' : trimmed.slice(attrEq + 1).trim();
    switch (key) {
      case 'path':
        path = attrValue || '/';
        break;
      case 'domain':
        host = attrValue.replace(/^\./, '').toLowerCase();
        break;
      case 'secure':
        secure = true;
        break;
      case 'httponly':
        httpOnly = true;
        break;
      case 'samesite':
        sameSite = attrValue.toLowerCase();
        break;
      default:
        break;
    }
  }
  return { name, value, path, host, secure, httpOnly, sameSite };
}

function defaultCookiePath(pathname: string): string {
  if (!pathname.startsWith('/') || pathname.indexOf('/', 1) === -1) {
    return '/';
  }
  return pathname.slice(0, pathname.lastIndexOf('/'));
}

function cookiePathMatches(requestPath: string, cookiePath: string): boolean {
  if (requestPath === cookiePath) return true;
  if (cookiePath === '/' || cookiePath.endsWith('/')) {
    return requestPath.startsWith(cookiePath);
  }
  return requestPath.startsWith(`${cookiePath}/`);
}

function cookieHostMatches(requestHost: string, cookieHost: string): boolean {
  return requestHost === cookieHost || requestHost.endsWith(`.${cookieHost}`);
}

export class CookieJar {
  private cookies: CookieEntry[] = [];

  addFromHeaders(setCookies: readonly string[], requestUrl: URL): void {
    for (const raw of setCookies) {
      const parsed = parseSetCookie(raw, requestUrl);
      if (!parsed) continue;
      if (parsed.value === '' || /^max-age=0$/i.test(raw)) {
        this.cookies = this.cookies.filter(
          (cookie) => !(cookie.name === parsed.name && cookie.path === parsed.path),
        );
        continue;
      }
      const existingIndex = this.cookies.findIndex(
        (cookie) => cookie.name === parsed.name && cookie.path === parsed.path,
      );
      if (existingIndex >= 0) {
        this.cookies[existingIndex] = parsed;
      } else {
        this.cookies.push(parsed);
      }
    }
  }

  headerFor(url: URL): string | undefined {
    const host = url.hostname.toLowerCase();
    const path = url.pathname || '/';
    const matching = this.cookies.filter(
      (cookie) => cookieHostMatches(host, cookie.host) && cookiePathMatches(path, cookie.path),
    );
    if (matching.length === 0) return undefined;
    return matching.map((cookie) => `${cookie.name}=${cookie.value}`).join('; ');
  }

  get(name: string): string | undefined {
    return this.cookies.find((cookie) => cookie.name === name)?.value;
  }

  list(): CookieEntry[] {
    return [...this.cookies];
  }
}

export interface BrowserResponse {
  status: number;
  headers: Headers;
  body: string;
  url: string;
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export function createInjectFetch(app: FastifyInstance): FetchLike {
  return async (input, init = {}) => {
    const requestUrl = new URL(
      typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
    );
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((value, key) => {
      headers[key] = value;
    });
    const method = (init.method ?? 'GET').toUpperCase();
    const payload = typeof init.body === 'string' ? init.body : undefined;
    const injected: LightMyRequestResponse = await app.inject({
      method: method as
        | 'GET'
        | 'POST'
        | 'PUT'
        | 'PATCH'
        | 'DELETE'
        | 'OPTIONS'
        | 'HEAD',
      url: `${requestUrl.pathname}${requestUrl.search}`,
      headers,
      ...(payload !== undefined ? { payload } : {}),
    });
    const responseHeaders = new Headers();
    for (const [key, value] of Object.entries(injected.headers)) {
      if (value === undefined) continue;
      if (Array.isArray(value)) {
        for (const item of value) responseHeaders.append(key, String(item));
      } else {
        responseHeaders.append(key, String(value));
      }
    }
    return new Response(injected.body, {
      status: injected.statusCode,
      headers: responseHeaders,
    });
  };
}

export class TestBrowser {
  readonly jar = new CookieJar();

  constructor(private readonly fetchImpl: FetchLike = globalThis.fetch.bind(globalThis)) {}

  async request(input: string | URL, init: RequestInit = {}): Promise<BrowserResponse> {
    const url = new URL(input);
    const headers = new Headers(init.headers);
    const cookie = this.jar.headerFor(url);
    if (cookie !== undefined) {
      headers.set('cookie', cookie);
    }
    const response = await this.fetchImpl(url, {
      ...init,
      headers,
      redirect: 'manual',
    });
    const setCookies =
      typeof response.headers.getSetCookie === 'function'
        ? response.headers.getSetCookie()
        : [];
    if (setCookies.length > 0) {
      this.jar.addFromHeaders(setCookies, url);
    }
    const body = await response.text();
    return {
      status: response.status,
      headers: response.headers,
      body,
      url: url.href,
    };
  }

  async postForm(
    input: string | URL,
    fields: Record<string, string>,
  ): Promise<BrowserResponse> {
    return this.request(input, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields).toString(),
    });
  }

  async follow(
    input: string | URL,
    init: RequestInit = {},
    options: { maxRedirects?: number } = {},
  ): Promise<BrowserResponse & { history: BrowserResponse[] }> {
    const maxRedirects = options.maxRedirects ?? 10;
    const history: BrowserResponse[] = [];
    let currentUrl = new URL(input);
    let currentInit: RequestInit = { ...init };
    for (let index = 0; index <= maxRedirects; index += 1) {
      const response = await this.request(currentUrl, currentInit);
      history.push(response);
      const location = response.headers.get('location');
      if (response.status >= 300 && response.status < 400 && location) {
        currentUrl = new URL(location, currentUrl);
        currentInit = {};
        continue;
      }
      return { ...response, history };
    }
    throw new Error(`too many redirects starting from ${String(input)}`);
  }
}

export interface ParsedLoginForm {
  action: string;
  csrf: string;
  fields: Record<string, { type: string; name: string; value: string }>;
}

export function parseLoginForm(html: string): ParsedLoginForm {
  const formMatch = /<form\b[^>]*\baction=["']([^"']+)["'][^>]*>/i.exec(html);
  if (!formMatch) {
    throw new Error('login form action not found');
  }
  const inputs = [...html.matchAll(/<input\b[^>]*>/gi)].map((match) => match[0]);
  const attrsOf = (tag: string): Record<string, string> => {
    const attrs: Record<string, string> = {};
    for (const attr of tag.matchAll(/([a-zA-Z0-9_-]+)=["']([^"']*)["']/g)) {
      attrs[attr[1]!.toLowerCase()] = attr[2]!;
    }
    return attrs;
  };
  const fields: ParsedLoginForm['fields'] = {};
  for (const tag of inputs) {
    const attrs = attrsOf(tag);
    if (attrs.name) {
      fields[attrs.name] = {
        type: attrs.type ?? 'text',
        name: attrs.name,
        value: attrs.value ?? '',
      };
    }
  }
  const csrf = fields._csrf?.value;
  if (csrf === undefined) {
    throw new Error('login form csrf field not found');
  }
  return { action: formMatch[1]!, csrf, fields };
}

export interface LoginFlowOptions {
  browser: TestBrowser;
  authorizationUrl: URL;
  redirectUri: string;
  email: string;
  password: string;
}

export interface LoginFlowResult {
  status: 'completed' | 'login_failed' | 'denied' | 'unexpected';
  callbackUrl?: URL;
  interactionUrl?: URL;
  loginPage?: BrowserResponse;
  loginForm?: ParsedLoginForm;
  loginResponse?: BrowserResponse;
  resumeResponse?: BrowserResponse;
  finalResponse?: BrowserResponse;
  authResponse: BrowserResponse;
}

function isRedirect(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

export async function performLoginFlow(options: LoginFlowOptions): Promise<LoginFlowResult> {
  const { browser, authorizationUrl, redirectUri } = options;
  const expectedRedirect = new URL(redirectUri);
  const authResponse = await browser.request(authorizationUrl);
  if (!isRedirect(authResponse.status)) {
    return { status: 'unexpected', authResponse };
  }
  const location = authResponse.headers.get('location');
  if (!location) {
    return { status: 'unexpected', authResponse };
  }
  const nextUrl = new URL(location, authorizationUrl);

  const followToCallback = async (
    firstResponse: BrowserResponse,
    fromUrl: URL,
  ): Promise<LoginFlowResult> => {
    let response = firstResponse;
    let currentUrl = fromUrl;
    for (let i = 0; i < 5; i += 1) {
      if (
        response.status >= 200 &&
        response.status < 400 &&
        currentUrl.origin === expectedRedirect.origin &&
        currentUrl.pathname === expectedRedirect.pathname
      ) {
        return {
          status: 'completed',
          authResponse,
          callbackUrl: currentUrl,
          loginResponse: firstResponse === authResponse ? undefined : firstResponse,
          finalResponse: response,
        };
      }
      const loc = response.headers.get('location');
      if (!isRedirect(response.status) || !loc) {
        return {
          status: 'unexpected',
          authResponse,
          finalResponse: response,
          callbackUrl: currentUrl,
        };
      }
      currentUrl = new URL(loc, currentUrl);
      response = await browser.request(currentUrl);
    }
    return { status: 'unexpected', authResponse, finalResponse: response };
  };

  if (nextUrl.pathname.startsWith('/interaction/')) {
    const loginPage = await browser.request(nextUrl);
    if (loginPage.status !== 200) {
      return {
        status: 'unexpected',
        authResponse,
        interactionUrl: nextUrl,
        loginPage,
      };
    }
    const loginForm = parseLoginForm(loginPage.body);
    const actionUrl = new URL(loginForm.action, nextUrl);
    const loginResponse = await browser.postForm(actionUrl, {
      _csrf: loginForm.csrf,
      email: options.email,
      password: options.password,
    });
    if (loginResponse.status === 401) {
      return {
        status: 'login_failed',
        authResponse,
        interactionUrl: nextUrl,
        loginPage,
        loginForm,
        loginResponse,
      };
    }
    if (loginResponse.status === 403) {
      return {
        status: 'denied',
        authResponse,
        interactionUrl: nextUrl,
        loginPage,
        loginForm,
        loginResponse,
      };
    }
    const resumeLocation = loginResponse.headers.get('location');
    if (!isRedirect(loginResponse.status) || !resumeLocation) {
      return {
        status: 'unexpected',
        authResponse,
        interactionUrl: nextUrl,
        loginPage,
        loginForm,
        loginResponse,
      };
    }
    const resumeUrl = new URL(resumeLocation, actionUrl);
    const resumeResponse = await browser.request(resumeUrl);
    const callbackLocation = resumeResponse.headers.get('location');
    if (isRedirect(resumeResponse.status) && callbackLocation) {
      const callbackUrl = new URL(callbackLocation, resumeUrl);
      const finalResponse = await browser.request(callbackUrl);
      return {
        status: 'completed',
        authResponse,
        interactionUrl: nextUrl,
        loginPage,
        loginForm,
        loginResponse,
        resumeResponse,
        callbackUrl,
        finalResponse,
      };
    }
    return {
      status: 'unexpected',
      authResponse,
      interactionUrl: nextUrl,
      loginPage,
      loginForm,
      loginResponse,
      resumeResponse,
      finalResponse: resumeResponse,
    };
  }

  const callbackLocation = nextUrl;
  if (
    callbackLocation.origin === expectedRedirect.origin &&
    callbackLocation.pathname === expectedRedirect.pathname
  ) {
    const finalResponse = await browser.request(callbackLocation);
    return {
      status: 'completed',
      authResponse,
      callbackUrl: callbackLocation,
      finalResponse,
    };
  }

  return followToCallback(authResponse, authorizationUrl);
}

export async function reservePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createNetServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address === null || typeof address === 'string') {
        server.close();
        reject(new Error('failed to reserve port'));
        return;
      }
      const { port } = address;
      server.close((error) => {
        if (error) reject(error);
        else resolve(port);
      });
    });
  });
}

export interface CallbackServer {
  port: number;
  origin: string;
  redirectUri: string;
  waitForCallback(timeoutMs?: number): Promise<URL>;
  reset(): void;
  close(): Promise<void>;
}

export function startCallbackServer(): Promise<CallbackServer> {
  return new Promise((resolve, reject) => {
    const received: URL[] = [];
    const waiters: Array<{
      resolve: (url: URL) => void;
      reject: (error: Error) => void;
      timer: NodeJS.Timeout;
    }> = [];

    const handler = (req: IncomingMessage, res: ServerResponse): void => {
      const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
      received.push(url);
      for (const waiter of waiters.splice(0)) {
        clearTimeout(waiter.timer);
        waiter.resolve(url);
      }
      res.statusCode = 200;
      res.setHeader('content-type', 'text/html; charset=utf-8');
      res.end('<!doctype html><html><body>callback received</body></html>');
    };

    const server: Server = createServer(handler);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address === null || typeof address === 'string') {
        server.close();
        reject(new Error('failed to start callback server'));
        return;
      }
      const origin = `http://127.0.0.1:${address.port}`;
      resolve({
        port: address.port,
        origin,
        redirectUri: `${origin}/callback`,
        waitForCallback(timeoutMs = 5000) {
          const existing = received.shift();
          if (existing) return Promise.resolve(existing);
          return new Promise<URL>((resolvePromise, rejectPromise) => {
            const timer = setTimeout(() => {
              const index = waiters.findIndex((waiter) => waiter.timer === timer);
              if (index >= 0) waiters.splice(index, 1);
              rejectPromise(new Error(`callback not received within ${timeoutMs}ms`));
            }, timeoutMs);
            waiters.push({ resolve: resolvePromise, reject: rejectPromise, timer });
          });
        },
        reset() {
          received.length = 0;
        },
        close() {
          for (const waiter of waiters.splice(0)) {
            clearTimeout(waiter.timer);
            waiter.reject(new Error('callback server closed'));
          }
          return new Promise<void>((resolveClose, rejectClose) => {
            server.close((error) => {
              if (error) rejectClose(error);
              else resolveClose();
            });
          });
        },
      });
    });
  });
}

export function makeAuthorizationUrl(
  config: oidcClient.Configuration,
  params: Record<string, string>,
): URL {
  return oidcClient.buildAuthorizationUrl(config, params);
}

export async function createPkce(): Promise<{
  codeVerifier: string;
  codeChallenge: string;
}> {
  const codeVerifier = oidcClient.randomPKCECodeVerifier();
  const codeChallenge = await oidcClient.calculatePKCECodeChallenge(codeVerifier);
  return { codeVerifier, codeChallenge };
}

export function issuerHealthUrl(config: AppConfig): string {
  return `${config.issuer}/health/live`;
}
