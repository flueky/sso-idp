import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { Page } from '@playwright/test';
import { Pool } from 'pg';

export interface E2eState {
  baseUrl: string;
  redirectUri: string;
  adminEmail: string;
  adminPassword: string;
  adminActivationToken: string;
  seedUser: { email: string; password: string; userId: string };
  seedClient: {
    clientId: string;
    clientSecret: string;
    dbId: string;
  };
}

export const STATE_PATH = path.resolve(process.cwd(), 'test-results', 'e2e-state.json');

export function readState(): E2eState {
  const raw = readFileSync(STATE_PATH, 'utf8');
  const state = JSON.parse(raw) as E2eState;
  if (!state.baseUrl || !state.redirectUri || !state.adminActivationToken) {
    throw new Error('E2E state file is incomplete');
  }
  return state;
}

export function createHarnessPool(): Pool {
  const url = process.env.TEST_DATABASE_URL?.trim() || 'postgres://sso:sso@127.0.0.1:5433/sso_test';
  return new Pool({ connectionString: url });
}

export interface PkceAuthorization {
  url: string;
  state: string;
  nonce: string;
  codeVerifier: string;
}

export function pkceAuthorizationUrl(
  baseUrl: string,
  clientId: string,
  redirectUri: string,
): PkceAuthorization {
  const state = randomBytes(16).toString('base64url');
  const nonce = randomBytes(16).toString('base64url');
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');
  const url = new URL('/oauth2/authorize', baseUrl);
  url.search = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid profile email',
    state,
    nonce,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
  }).toString();
  return { url: url.toString(), state, nonce, codeVerifier };
}

/**
 * 用 Playwright 的路由拦截模拟依赖方回调页：仅捕获真实浏览器完成的重定向，不新增产品接口。
 */
export async function installCallbackRoute(page: Page): Promise<void> {
  await page.route('**/callback**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'text/html; charset=utf-8',
      body: '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>回调</title></head><body><p>回调已接收</p></body></html>',
    });
  });
}
