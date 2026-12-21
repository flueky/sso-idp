import { randomBytes } from 'node:crypto';
import { expect, test } from '@playwright/test';
import {
  installCallbackRoute,
  pkceAuthorizationUrl,
  readState,
} from './support.js';

test.describe.configure({ mode: 'serial' });

test('账户门户：查看/撤销 SSO 会话、改密使旧会话失效、退出清除 Cookie', async ({
  page,
  context,
}) => {
  const state = readState();
  const { email, password } = state.seedUser;
  const newPassword = `Portal-New-${randomBytes(4).toString('hex')}`;
  await installCallbackRoute(page);

  const authorizeAndLogin = async (credential: string) => {
    const auth = pkceAuthorizationUrl(
      state.baseUrl,
      state.seedClient.clientId,
      state.redirectUri,
    );
    await page.goto(auth.url);
    await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();
    await page.locator('input[name="email"]').fill(email);
    await page.locator('input[name="password"]').fill(credential);
    await page.getByRole('button', { name: '登录' }).click();
    await page.waitForURL((url) => url.pathname === '/callback', { timeout: 20_000 });
    const callbackUrl = new URL(page.url());
    expect(callbackUrl.searchParams.get('code')).toBeTruthy();
    expect(callbackUrl.searchParams.get('error')).toBeNull();
    expect(callbackUrl.searchParams.get('state')).toBe(auth.state);
  };

  // 1. 用户在 /account/login 登录门户。
  await page.goto('/account/login');
  await page.locator('input[name="email"]').fill(email);
  await page.locator('input[name="password"]').fill(password);
  await page.getByRole('button', { name: '登录' }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText(email)).toBeVisible();

  // 2. 通过真实 OIDC 授权建立一条 SSO 会话。
  await authorizeAndLogin(password);

  // 3. /account 展示活跃 SSO 会话并可撤销。
  await page.goto('/account');
  const revokeForm = page.locator('form[action^="/account/sessions/"][action$="/revoke"]');
  await expect(revokeForm).toHaveCount(1);
  const revokeAction = (await revokeForm.getAttribute('action'))!;
  const sessionId = revokeAction.split('/')[3];
  await expect(page.getByText(`会话 ${sessionId}`, { exact: false })).toBeVisible();
  await revokeForm.getByRole('button', { name: '撤销此会话' }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText('暂无活跃的登录会话。')).toBeVisible();

  // 4. 撤销后再次授权要求重新登录。
  const authAfterRevoke = pkceAuthorizationUrl(
    state.baseUrl,
    state.seedClient.clientId,
    state.redirectUri,
  );
  await page.goto(authAfterRevoke.url);
  await expect(page).toHaveURL(/\/interaction\//);
  await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();

  // 5. 重新登录后建立新会话，再修改密码。
  await authorizeAndLogin(password);
  await page.goto('/account/password');
  await page.locator('input[name="currentPassword"]').fill(password);
  await page.locator('input[name="newPassword"]').fill(newPassword);
  await page.getByRole('button', { name: '修改密码' }).click();
  await expect(page).toHaveURL(/\/account\?password_changed=1$/);

  // 6. 改密后旧 SSO 会话失效：再次授权必须重新登录。
  const authAfterPassword = pkceAuthorizationUrl(
    state.baseUrl,
    state.seedClient.clientId,
    state.redirectUri,
  );
  await page.goto(authAfterPassword.url);
  await expect(page).toHaveURL(/\/interaction\//);
  await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();
  await page.locator('input[name="email"]').fill(email);
  await page.locator('input[name="password"]').fill(newPassword);
  await page.getByRole('button', { name: '登录' }).click();
  await page.waitForURL((url) => url.pathname === '/callback', { timeout: 20_000 });
  expect(new URL(page.url()).searchParams.get('code')).toBeTruthy();

  // 7. 旧密码被拒绝，新密码可登录门户。
  await page.goto('/account/login');
  await page.locator('input[name="email"]').fill(email);
  await page.locator('input[name="password"]').fill(password);
  await page.getByRole('button', { name: '登录' }).click();
  await expect(page.getByText('登录失败，请检查邮箱和密码。')).toBeVisible();
  // 失败响应会重渲染空表单，必须重新填写邮箱。
  await page.locator('input[name="email"]').fill(email);
  await page.locator('input[name="password"]').fill(newPassword);
  await page.getByRole('button', { name: '登录' }).click();
  await expect(page).toHaveURL(/\/account$/);

  // 8. 退出登录清除门户 Cookie，随后 /account 回到登录页。
  await page.getByRole('button', { name: '退出账户中心' }).click();
  await expect(page).toHaveURL(/\/account\/login$/);
  const cookies = await context.cookies();
  expect(cookies.find((cookie) => cookie.name === 'sso_portal_session')).toBeUndefined();
  await page.goto('/account');
  await expect(page).toHaveURL(/\/account\/login$/);
});
