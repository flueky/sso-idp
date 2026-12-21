import { defineConfig, devices } from '@playwright/test';

/**
 * 单一实现：未提供 E2E_BASE_URL 时由 webServer 启动本地 app + 测试库。
 * 提供 E2E_BASE_URL 时复用外部已启动的实例（不启动第二个进程）。
 */
const externalBaseUrl = process.env.E2E_BASE_URL?.trim();
const baseURL = externalBaseUrl && externalBaseUrl.length > 0
  ? externalBaseUrl.replace(/\/+$/, '')
  : 'http://127.0.0.1:3101';

const testDatabaseUrl =
  process.env.TEST_DATABASE_URL?.trim() || 'postgres://sso:sso@127.0.0.1:5433/sso_test';

export default defineConfig({
  testDir: './tests/e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: 'list',
  timeout: 90_000,
  expect: { timeout: 10_000 },
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: externalBaseUrl
    ? undefined
    : {
        command: 'npx tsx tests/e2e/start-server.ts',
        url: `${baseURL}/health/live`,
        reuseExistingServer: false,
        timeout: 120_000,
        env: {
          TEST_DATABASE_URL: testDatabaseUrl,
          E2E_BASE_URL: baseURL,
          NODE_ENV: 'test',
        },
      },
});
