import type { Pool } from 'pg';
import { createTestApp, type TestAppContext } from './app.js';
import { reservePort } from './oidc.js';

export interface ListeningTestApp extends TestAppContext {
  port: number;
  baseUrl: string;
  close(): Promise<void>;
}

/**
 * Starts a real listening test app against the test database. The issuer is derived from the
 * bound loopback address so provider URLs, cookies and callbacks all share one origin.
 */
export async function startListeningTestApp(
  pool: Pool,
  overrides: Record<string, unknown> = {},
  options: { port?: number } = {},
): Promise<ListeningTestApp> {
  const port = options.port ?? (await reservePort());
  const baseUrl = `http://127.0.0.1:${port}`;
  const ctx = await createTestApp(pool, {
    ISSUER: baseUrl,
    ALLOW_INSECURE_HTTP: 'true',
    ...overrides,
  });
  await ctx.app.listen({ host: '127.0.0.1', port });
  return {
    ...ctx,
    port,
    baseUrl,
    async close(): Promise<void> {
      await ctx.app.close();
    },
  };
}
