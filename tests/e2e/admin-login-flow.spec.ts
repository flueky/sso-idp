import { randomBytes } from 'node:crypto';
import { expect, test } from '@playwright/test';
import {
  installCallbackRoute,
  pkceAuthorizationUrl,
  readState,
} from './support.js';

test.describe.configure({ mode: 'serial' });

test('管理员 bootstrap/激活/登录 → 分组/用户/客户端/分配/激活 → 浏览器 OIDC 登录 → 禁用拒绝 → 审计检索', async ({
  page,
}) => {
  const state = readState();
  const userEmail = `e2e-admin-flow-${Date.now()}@example.com`;
  const userPassword = `User-Password-${randomBytes(4).toString('hex')}`;
  const userDisplayName = 'E2E 旅程用户';
  const clientName = 'E2E Journey Client';
  await installCallbackRoute(page);

  // 1. 服务 bootstrap 的管理员通过真实激活页设置密码。
  await page.goto(`/admin/activate/${state.adminActivationToken}`);
  await expect(page.getByRole('heading', { name: '激活管理员账户' })).toBeVisible();
  await page.locator('input[name="password"]').fill(state.adminPassword);
  await page.getByRole('button', { name: '提交' }).click();
  await expect(page).toHaveURL(/\/admin\/login\?activated=1$/);

  // 2. 管理员登录控制台。
  await page.goto('/admin/login');
  await page.locator('input[name="email"]').fill(state.adminEmail);
  await page.locator('input[name="password"]').fill(state.adminPassword);
  await page.getByRole('button', { name: '登录' }).click();
  await expect(page).toHaveURL(/\/admin\/users$/);

  // 3. 创建分组。
  await page.goto('/admin/groups/new');
  await page.locator('input[name="name"]').fill('E2E 分组');
  await page.getByRole('button', { name: '创建分组' }).click();
  await expect(page).toHaveURL(/\/admin\/groups\/[0-9a-f-]+$/);
  const groupId = new URL(page.url()).pathname.split('/').pop()!;
  await expect(page.getByRole('heading', { name: '分组详情' })).toBeVisible();

  // 4. 创建用户并取得一次性激活链接。
  await page.goto('/admin/users/new');
  await page.locator('input[name="email"]').fill(userEmail);
  await page.locator('input[name="displayName"]').fill(userDisplayName);
  await page.getByRole('button', { name: '创建用户' }).click();
  await expect(
    page.getByText('用户已创建。请立即复制下方一次性激活链接并发送给用户。'),
  ).toBeVisible();
  const activationLink = (await page.locator('code.link').textContent())!.trim();
  const userDetailHref = (await page.locator('.one-time a').getAttribute('href'))!;
  const userId = userDetailHref.split('/').pop()!;
  expect(activationLink).toMatch(/\/activate\//);

  // 5. 把用户加入分组。
  await page.goto(`/admin/groups/${groupId}`);
  await page.locator('select[name="userId"]').selectOption(userId);
  await page.getByRole('button', { name: '添加成员' }).click();
  await expect(page.getByRole('cell', { name: userEmail })).toBeVisible();

  // 6. 创建 web 客户端并取得 client_id / secret / callback。
  await page.goto('/admin/clients/new');
  await page.locator('input[name="name"]').fill(clientName);
  await page.locator('select[name="clientType"]').selectOption('web');
  await page.locator('select[name="tokenEndpointAuthMethod"]').selectOption('client_secret_basic');
  await page.locator('textarea[name="redirectUris"]').fill(state.redirectUri);
  await page.locator('input[name="scopes"]').fill('openid,profile,email');
  await page.getByRole('button', { name: '创建客户端' }).click();
  await expect(page.getByRole('heading', { name: '客户端已创建' })).toBeVisible();
  const clientId = (await page.locator('dd.client-id').textContent())!.trim();
  const clientSecret = (await page.locator('code.secret').textContent())!.trim();
  expect(clientId).toBeTruthy();
  expect(clientSecret).toBeTruthy();
  const clientDetailHref = (await page.locator('a[href^="/admin/clients/"]').last().getAttribute('href'))!;
  const clientDbId = clientDetailHref.split('/').pop()!;

  // 7. 给用户分配该客户端访问权。
  await page.goto(`/admin/clients/${clientDbId}`);
  await page.locator('select[name="assignments"]').selectOption([`user:${userId}`]);
  await page.getByRole('button', { name: '保存分配' }).click();
  await expect(page.locator('p.muted').filter({ hasText: '当前分配' })).toContainText(
    `user:${userId}`,
  );

  // 8. 用户通过一次性链接激活。
  await page.goto(activationLink);
  await expect(page.getByRole('heading', { name: '设置密码' })).toBeVisible();
  await page.locator('input[name="password"]').fill(userPassword);
  await page.getByRole('button', { name: '激活账户' }).click();
  await expect(page).toHaveURL(/\/account\/login\?activated=1$/);

  // 9. 浏览器完成 OIDC 登录并回跳到回调，捕获 code。
  const auth = pkceAuthorizationUrl(state.baseUrl, clientId, state.redirectUri);
  await page.goto(auth.url);
  await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();
  await expect(page.getByText(`使用平台账号登录 ${clientName}`, { exact: false })).toBeVisible();
  await page.locator('input[name="email"]').fill(userEmail);
  await page.locator('input[name="password"]').fill(userPassword);
  await page.getByRole('button', { name: '登录' }).click();
  await page.waitForURL((url) => url.pathname === '/callback', { timeout: 20_000 });
  const callbackUrl = new URL(page.url());
  expect(callbackUrl.searchParams.get('code')).toBeTruthy();
  expect(callbackUrl.searchParams.get('state')).toBe(auth.state);
  expect(callbackUrl.searchParams.get('error')).toBeNull();

  // 10. 管理员禁用用户后再次授权必须重新登录且不能签发 code。
  await page.goto(`/admin/users/${userId}`);
  await page.getByRole('button', { name: '禁用用户并撤销会话' }).click();
  await expect(page).toHaveURL(new RegExp(`/admin/users/${userId}$`));
  await expect(page.getByText('disabled', { exact: true })).toBeVisible();

  const authAfterDisable = pkceAuthorizationUrl(state.baseUrl, clientId, state.redirectUri);
  await page.goto(authAfterDisable.url);
  await expect(page).toHaveURL(/\/interaction\//);
  await expect(page.getByRole('heading', { name: '登录' })).toBeVisible();
  await page.locator('input[name="email"]').fill(userEmail);
  await page.locator('input[name="password"]').fill(userPassword);
  await page.getByRole('button', { name: '登录' }).click();
  await expect(page.getByText('登录失败，请检查邮箱和密码')).toBeVisible();
  expect(page.url()).not.toContain('code=');

  // 11. 审计页可检索登录、禁用与管理员登录事件。
  for (const eventType of ['user.login', 'user.disabled', 'admin.login']) {
    await page.goto(`/admin/audit?eventType=${encodeURIComponent(eventType)}`);
    await expect(page.getByRole('heading', { name: '审计日志' })).toBeVisible();
    await expect(page.locator('table tbody')).toContainText(eventType);
  }
});
