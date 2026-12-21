import { createHash } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { canUserAccessClient, listClientAssignments } from '../../src/modules/access/service.js';
import {
  activateAdminWithToken,
  bootstrapFirstAdmin,
} from '../../src/modules/admins/service.js';
import { addGroupMember, createGroup } from '../../src/modules/groups/service.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { loadProviderClient } from '../../src/modules/clients/service.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import {
  createInjectFetch,
  parseLoginForm,
  performLoginFlow,
  seedUser,
  TestBrowser,
  type BrowserResponse,
} from '../helpers/oidc.js';

const systemActor: AuditActor = { type: 'system', id: null };
const BASE = 'https://idp.test';
const ADMIN_PASSWORD = 'Admin-Password-123456';

function csrfOf(html: string): string {
  const match = /name="_csrf"\s+value="([^"]+)"/.exec(html);
  if (!match) throw new Error('csrf field not found');
  return match[1]!;
}

function secretOf(html: string): string | undefined {
  return /<code class="secret">(sec_[A-Za-z0-9_-]+)<\/code>/.exec(html)?.[1];
}

function oauthClientIdOf(html: string): string | undefined {
  return /<dd class="client-id">(app_[A-Za-z0-9_-]+)<\/dd>/.exec(html)?.[1];
}

function sha256Prefix(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 16);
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

async function createWebClient(browser: TestBrowser, overrides: Record<string, string> = {}) {
  const form = await browser.request(`${BASE}/admin/clients/new`);
  expect(form.status).toBe(200);
  return browser.postForm(`${BASE}/admin/clients`, {
    _csrf: csrfOf(form.body),
    name: 'Console Client',
    description: 'created from console',
    clientType: 'web',
    tokenEndpointAuthMethod: 'client_secret_basic',
    redirectUris: 'https://client.example.com/callback',
    scopes: 'openid,profile',
    ...overrides,
  });
}

function authorizationUrl(clientId: string, redirectUri: string, challenge: string): URL {
  const url = new URL('/oauth2/authorize', BASE);
  url.search = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid',
    state: 'console-state',
    nonce: 'console-nonce',
    code_challenge: challenge,
    code_challenge_method: 'S256',
  }).toString();
  return url;
}

describe('admin console client management', () => {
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
    vi.restoreAllMocks();
    await ctx.app.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('shows a web secret once with no-store, stores only ciphertext, and hides it on refresh', async () => {
    const created = await createWebClient(browser);
    expect(created.status).toBe(200);
    expect(created.headers.get('cache-control')).toBe('no-store');
    const rawSecret = secretOf(created.body);
    const clientId = oauthClientIdOf(created.body);
    expect(rawSecret).toMatch(/^sec_[A-Za-z0-9_-]+$/);
    expect(clientId).toMatch(/^app_[A-Za-z0-9_-]+$/);

    const rows = await pool.query<{
      id: string;
      fingerprint: string;
      secret_ciphertext: Buffer;
    }>(
      `SELECT c.id, s.fingerprint, s.secret_ciphertext
         FROM clients c JOIN client_secrets s ON s.client_id = c.id AND s.status = 'active'
        WHERE c.client_id = $1`,
      [clientId],
    );
    expect(rows.rows).toHaveLength(1);
    expect(rows.rows[0]!.fingerprint).toBe(sha256Prefix(rawSecret!));
    expect(Buffer.from(rows.rows[0]!.secret_ciphertext).toString('utf8')).not.toContain(rawSecret!);

    const detail = await browser.request(`${BASE}/admin/clients/${rows.rows[0]!.id}`);
    expect(detail.status).toBe(200);
    expect(detail.body).toContain(clientId!);
    expect(detail.body).toContain(rows.rows[0]!.fingerprint);
    expect(detail.body).not.toContain(rawSecret!);
    expect(secretOf(detail.body)).toBeUndefined();

    const list = await browser.request(`${BASE}/admin/clients`);
    expect(list.status).toBe(200);
    expect(list.body).toContain('Console Client');
    expect(list.body).not.toContain(rawSecret!);

    const publicCreated = await createWebClient(browser, {
      name: 'Public Client',
      clientType: 'spa',
      tokenEndpointAuthMethod: 'none',
      redirectUris: 'https://spa.example.com/callback',
    });
    expect(publicCreated.status).toBe(200);
    expect(secretOf(publicCreated.body)).toBeUndefined();
    expect(publicCreated.body).toContain('公共客户端无 secret');
  });

  it('invalidates the client after redirect URI changes and accepts only the new URI', async () => {
    const created = await createWebClient(browser);
    const clientId = oauthClientIdOf(created.body)!;
    const row = await pool.query<{ id: string }>('SELECT id FROM clients WHERE client_id = $1', [
      clientId,
    ]);
    const id = row.rows[0]!.id;
    const invalidate = vi.spyOn(ctx.runtime, 'invalidateClient');

    const detail = await browser.request(`${BASE}/admin/clients/${id}`);
    const updated = await browser.postForm(`${BASE}/admin/clients/${id}`, {
      _csrf: csrfOf(detail.body),
      name: 'Console Client',
      description: 'updated',
      clientType: 'web',
      tokenEndpointAuthMethod: 'client_secret_basic',
      redirectUris: 'https://client.example.com/callback\nhttps://new.example.com/callback',
      scopes: 'openid',
    });
    expect(updated.status).toBe(303);
    expect(invalidate).toHaveBeenCalledWith(clientId);

    const loaded = await loadProviderClient(pool, ctx.encryptionKey, clientId);
    expect(loaded?.metadata.redirect_uris).toEqual([
      'https://client.example.com/callback',
      'https://new.example.com/callback',
    ]);

    const browser2 = new TestBrowser(createInjectFetch(ctx.app));
    const challenge = createHash('sha256').update('verifier').digest('base64url');
    const accepted = await browser2.request(
      authorizationUrl(clientId, 'https://new.example.com/callback', challenge),
    );
    expect(accepted.status).toBe(303);
    expect(accepted.headers.get('location')).toContain('/interaction/');

    const rejected = await browser2.request(
      authorizationUrl(clientId, 'https://old.example.com/callback', challenge),
    );
    expect(rejected.status).toBe(400);
    expect(rejected.headers.get('location')).toBeNull();
    expect(rejected.body).toContain('invalid_redirect_uri');
  });

  it('invalidates the client when its status changes', async () => {
    const created = await createWebClient(browser);
    const clientId = oauthClientIdOf(created.body)!;
    const row = await pool.query<{ id: string }>('SELECT id FROM clients WHERE client_id = $1', [
      clientId,
    ]);
    const id = row.rows[0]!.id;
    const invalidate = vi.spyOn(ctx.runtime, 'invalidateClient');
    const detail = await browser.request(`${BASE}/admin/clients/${id}`);

    const disabled = await browser.postForm(`${BASE}/admin/clients/${id}/status`, {
      _csrf: csrfOf(detail.body),
      status: 'disabled',
    });
    expect(disabled.status).toBe(303);
    expect(invalidate).toHaveBeenCalledWith(clientId);

    const reenabled = await browser.postForm(`${BASE}/admin/clients/${id}/status`, {
      _csrf: csrfOf(detail.body),
      status: 'active',
    });
    expect(reenabled.status).toBe(303);
    expect(invalidate).toHaveBeenCalledTimes(2);
    expect((await listAudit(pool, { eventType: 'client.status_changed', targetId: id })).items).toHaveLength(2);
  });

  it('requires ROTATE confirmation, shows the replacement secret once, and keeps audit clean', async () => {
    const created = await createWebClient(browser);
    const rawSecret = secretOf(created.body)!;
    const clientId = oauthClientIdOf(created.body)!;
    const row = await pool.query<{ id: string }>('SELECT id FROM clients WHERE client_id = $1', [
      clientId,
    ]);
    const id = row.rows[0]!.id;
    const invalidate = vi.spyOn(ctx.runtime, 'invalidateClient');

    const confirmPage = await browser.request(`${BASE}/admin/clients/${id}/rotate-secret`);
    expect(confirmPage.status).toBe(200);
    expect(confirmPage.headers.get('cache-control')).toBe('no-store');

    const missing = await browser.postForm(`${BASE}/admin/clients/${id}/rotate-secret`, {
      _csrf: csrfOf(confirmPage.body),
      confirm: 'yes',
    });
    expect(missing.status).toBe(400);
    expect((await listAudit(pool, { eventType: 'client.secret_rotated' })).items).toHaveLength(0);
    expect((await loadProviderClient(pool, ctx.encryptionKey, clientId))?.metadata.client_secret).toBe(
      rawSecret,
    );

    const rotated = await browser.postForm(`${BASE}/admin/clients/${id}/rotate-secret`, {
      _csrf: csrfOf(confirmPage.body),
      confirm: 'ROTATE',
    });
    expect(rotated.status).toBe(200);
    expect(rotated.headers.get('cache-control')).toBe('no-store');
    const nextSecret = secretOf(rotated.body);
    expect(nextSecret).toBeDefined();
    expect(nextSecret).not.toBe(rawSecret);
    expect(invalidate).toHaveBeenCalledWith(clientId);

    const loaded = await loadProviderClient(pool, ctx.encryptionKey, clientId);
    expect(loaded?.metadata.client_secret).toBe(nextSecret);
    expect(loaded?.metadata.client_secret).not.toBe(rawSecret);

    const audit = await listAudit(pool, { eventType: 'client.secret_rotated', targetId: id });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]!.metadata.fingerprint).toBe(sha256Prefix(nextSecret!));
    expect(JSON.stringify(audit.items)).not.toContain(rawSecret);
    expect(JSON.stringify(audit.items)).not.toContain(nextSecret!);

    const refresh = await browser.request(`${BASE}/admin/clients/${id}`);
    expect(refresh.body).not.toContain(nextSecret!);
  });

  it('applies assignment changes and rejects a user without access', async () => {
    const created = await createWebClient(browser);
    const clientId = oauthClientIdOf(created.body)!;
    const row = await pool.query<{ id: string }>('SELECT id FROM clients WHERE client_id = $1', [
      clientId,
    ]);
    const id = row.rows[0]!.id;
    const seeded = await seedUser(pool, {
      email: 'member@example.com',
      password: 'User-Password-123456',
    });
    const group = await createGroup(pool, { name: 'Team' }, systemActor);
    await addGroupMember(pool, group.id, seeded.user.id, systemActor);
    expect(await canUserAccessClient(pool, seeded.user.id, id)).toBe(false);

    const detail = await browser.request(`${BASE}/admin/clients/${id}`);
    const assigned = await browser.postForm(`${BASE}/admin/clients/${id}/assignments`, {
      _csrf: csrfOf(detail.body),
      assignments: `group:${group.id}`,
    });
    expect(assigned.status).toBe(303);
    expect(assigned.headers.get('location')).toBe(`/admin/clients/${id}`);
    expect(await listClientAssignments(pool, id)).toEqual([
      { subjectType: 'group', subjectId: group.id },
    ]);
    expect(await canUserAccessClient(pool, seeded.user.id, id)).toBe(true);

    const assignedDetail = await browser.request(`${BASE}/admin/clients/${id}`);
    await browser.postForm(`${BASE}/admin/clients/${id}/assignments`, {
      _csrf: csrfOf(assignedDetail.body),
      assignments: 'all',
    });
    expect(await canUserAccessClient(pool, seeded.user.id, id)).toBe(true);

    const emptyDetail = await browser.request(`${BASE}/admin/clients/${id}`);
    await browser.postForm(`${BASE}/admin/clients/${id}/assignments`, {
      _csrf: csrfOf(emptyDetail.body),
    });
    expect(await canUserAccessClient(pool, seeded.user.id, id)).toBe(false);

    const userBrowser = new TestBrowser(createInjectFetch(ctx.app));
    const flow = await performLoginFlow({
      browser: userBrowser,
      authorizationUrl: authorizationUrl(
        clientId,
        'https://client.example.com/callback',
        createHash('sha256').update('assignment-verifier').digest('base64url'),
      ),
      redirectUri: 'https://client.example.com/callback',
      email: seeded.email,
      password: seeded.password,
    });
    expect(flow.status).toBe('denied');
    expect(flow.loginResponse?.status).toBe(403);
  });

  it('requires DELETE confirmation before removing a client and invalidates afterwards', async () => {
    const created = await createWebClient(browser);
    const clientId = oauthClientIdOf(created.body)!;
    const row = await pool.query<{ id: string }>('SELECT id FROM clients WHERE client_id = $1', [
      clientId,
    ]);
    const id = row.rows[0]!.id;
    const invalidate = vi.spyOn(ctx.runtime, 'invalidateClient');

    const confirmPage = await browser.request(`${BASE}/admin/clients/${id}/delete`);
    expect(confirmPage.status).toBe(200);
    expect(confirmPage.headers.get('cache-control')).toBe('no-store');
    const bad = await browser.postForm(`${BASE}/admin/clients/${id}/delete`, {
      _csrf: csrfOf(confirmPage.body),
      confirm: 'delete',
    });
    expect(bad.status).toBe(400);
    expect(await pool.query('SELECT 1 FROM clients WHERE id = $1', [id])).toHaveProperty(
      'rowCount',
      1,
    );

    const removed = await browser.postForm(`${BASE}/admin/clients/${id}/delete`, {
      _csrf: csrfOf(confirmPage.body),
      confirm: 'DELETE',
    });
    expect(removed.status).toBe(303);
    expect(removed.headers.get('location')).toBe('/admin/clients');
    expect(invalidate).toHaveBeenCalledWith(clientId);
    expect(await pool.query('SELECT 1 FROM clients WHERE id = $1', [id])).toHaveProperty(
      'rowCount',
      0,
    );

    const list = await browser.request(`${BASE}/admin/clients`);
    expect(list.body).not.toContain('Console Client');
    const audit = await listAudit(pool, { eventType: 'client.deleted', targetId: id });
    expect(audit.items).toHaveLength(1);
  });

  it('rejects a POST without CSRF', async () => {
    const response = await browser.postForm(`${BASE}/admin/clients`, { name: 'No CSRF' });
    expect(response.status).toBe(403);
  });
});
