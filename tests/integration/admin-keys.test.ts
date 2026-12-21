import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  activateAdminWithToken,
  bootstrapFirstAdmin,
} from '../../src/modules/admins/service.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { getPublicJwks, listSigningKeys } from '../../src/modules/keys/service.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { createInjectFetch, parseLoginForm, TestBrowser, type BrowserResponse } from '../helpers/oidc.js';

const systemActor: AuditActor = { type: 'system', id: null };
const BASE = 'https://idp.test';
const ADMIN_PASSWORD = 'Admin-Password-123456';

function csrfOf(html: string): string {
  const match = /name="_csrf"\s+value="([^"]+)"/.exec(html);
  if (!match) throw new Error('csrf field not found');
  return match[1]!;
}

async function seedAdmin(pool: Pool): Promise<void> {
  const issued = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);
  await activateAdminWithToken(pool, issued.token, ADMIN_PASSWORD, systemActor);
}

async function loginAdmin(browser: TestBrowser): Promise<BrowserResponse> {
  const page = await browser.request(`${BASE}/admin/login`);
  expect(page.status).toBe(200);
  const form = parseLoginForm(page.body);
  return browser.postForm(new URL(form.action, BASE).href, {
    _csrf: form.csrf,
    email: 'root@example.com',
    password: ADMIN_PASSWORD,
  });
}

describe('admin console signing key management', () => {
  let pool: Pool;
  let ctx: TestAppContext;
  let browser: TestBrowser;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    await seedAdmin(pool);
    ctx = await createTestApp(pool);
    browser = new TestBrowser(createInjectFetch(ctx.app));
    expect((await loginAdmin(browser)).status).toBe(303);
  });

  afterEach(async () => {
    await ctx.app.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('lists keys without private material', async () => {
    const page = await browser.request(`${BASE}/admin/keys`);
    expect(page.status).toBe(200);
    expect(page.headers.get('cache-control')).toBe('no-store');
    const keys = await listSigningKeys(pool);
    expect(keys).toHaveLength(1);
    expect(keys[0]!.status).toBe('active');
    expect(page.body).toContain(keys[0]!.kid);
    expect(page.body).not.toContain('"d":');
    expect(page.body).not.toMatch(/private[_-]?key/i);
  });

  it('requires ROTATE confirmation before creating a next key', async () => {
    const page = await browser.request(`${BASE}/admin/keys/rotate`);
    expect(page.status).toBe(200);
    expect(page.headers.get('cache-control')).toBe('no-store');

    const missing = await browser.postForm(`${BASE}/admin/keys/rotate`, {
      _csrf: csrfOf(page.body),
      confirm: 'rotate',
    });
    expect(missing.status).toBe(400);
    expect((await listSigningKeys(pool)).map((key) => key.status)).toEqual(['active']);
    expect((await listAudit(pool, { eventType: 'signing_key.created' })).items).toHaveLength(0);
  });

  it('creates a next key without publishing it and audits only public metadata', async () => {
    const page = await browser.request(`${BASE}/admin/keys/rotate`);
    const rotated = await browser.postForm(`${BASE}/admin/keys/rotate`, {
      _csrf: csrfOf(page.body),
      confirm: 'ROTATE',
    });
    expect(rotated.status).toBe(303);
    expect(rotated.headers.get('location')).toBe('/admin/keys?rotated=1');
    expect(rotated.headers.get('cache-control')).toBe('no-store');

    const keys = await listSigningKeys(pool);
    expect(keys).toHaveLength(2);
    expect(keys.map((key) => key.status).sort()).toEqual(['active', 'next']);
    const next = keys.find((key) => key.status === 'next')!;
    expect(next.publicJwk.d).toBeUndefined();
    expect(next.publicJwk.n).toBeTypeOf('string');

    const jwks = await getPublicJwks(pool);
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]!.kid).not.toBe(next.kid);

    const list = await browser.request(`${BASE}/admin/keys`);
    expect(list.body).toContain('重启服务后生效');
    expect(list.body).toContain(next.kid);
    expect(list.body).not.toContain('"d":');
    expect(list.body).not.toMatch(/private[_-]?key/i);

    const audit = await listAudit(pool, { eventType: 'signing_key.created', targetId: next.id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]!.metadata.kid).toBe(next.kid);
    expect(audit.items[0]!.metadata.fingerprint).toBeTypeOf('string');
    expect(JSON.stringify(audit.items)).not.toContain(JSON.stringify(next.publicJwk.n));
  });

  it('rejects a POST without CSRF', async () => {
    const response = await browser.postForm(`${BASE}/admin/keys/rotate`, { confirm: 'ROTATE' });
    expect(response.status).toBe(403);
  });
});
