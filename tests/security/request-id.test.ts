import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listAudit } from '../../src/modules/audit/service.js';
import { deriveKey } from '../../src/modules/keys/keyring.js';
import { createCsrf } from '../../src/modules/web/csrf.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

describe('bounded x-request-id', () => {
  let pool: Pool;
  let ctx: TestAppContext;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    ctx = await createTestApp(pool);
  });

  afterEach(async () => {
    await ctx.app.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  async function probe(header: string): Promise<{
    status: number;
    echoed: string;
    auditRequestId: string | null;
  }> {
    const csrf = createCsrf(deriveKey(ctx.config.appMasterKey, 'csrf'));
    const response = await ctx.app.inject({
      method: 'POST',
      url: '/admin/login',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: `sso_csrf=${csrf.cookie}`,
        'x-request-id': header,
      },
      payload: new URLSearchParams({
        _csrf: csrf.token,
        email: 'nobody@example.com',
        password: 'Wrong-Password-123',
      }).toString(),
    });
    const audit = await listAudit(pool, { eventType: 'admin.login' });
    return {
      status: response.statusCode,
      echoed: String(response.headers['x-request-id'] ?? ''),
      auditRequestId: audit.items[0]?.requestId ?? null,
    };
  }

  it('preserves a well-formed header in the response and audit', async () => {
    const valid = 'client-req-123.ABC:9';
    const result = await probe(valid);
    expect(result.status).toBe(401);
    expect(result.echoed).toBe(valid);
    expect(result.auditRequestId).toBe(valid);
  });

  it('replaces an invalid-character header with a UUID', async () => {
    const injected = `req-<script>alert(1)</script>-${randomUUID()}`;
    const result = await probe(injected);
    expect(result.status).toBe(401);
    expect(result.echoed).toMatch(UUID_PATTERN);
    expect(result.echoed).not.toBe(injected);
    expect(result.auditRequestId).toMatch(UUID_PATTERN);
  });

  it('replaces an overlong header with a UUID', async () => {
    const injected = `a-${'x'.repeat(80)}`;
    const result = await probe(injected);
    expect(result.status).toBe(401);
    expect(result.echoed).toMatch(UUID_PATTERN);
    expect(result.auditRequestId).toMatch(UUID_PATTERN);
  });

  it('replaces a whitespace-only header with a UUID', async () => {
    const result = await probe('   ');
    expect(result.status).toBe(401);
    expect(result.echoed).toMatch(UUID_PATTERN);
    expect(result.auditRequestId).toMatch(UUID_PATTERN);
  });
});
