import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  activateAdminWithToken,
  bootstrapFirstAdmin,
} from '../../src/modules/admins/service.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { DEFAULT_SETTINGS, getSettings } from '../../src/modules/settings/service.js';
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

function formFor(csrf: string, patch: Record<string, string> = {}): Record<string, string> {
  const fields: Record<string, string> = { _csrf: csrf };
  for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) {
    fields[key] = String(value);
  }
  return { ...fields, ...patch };
}

describe('admin console settings management', () => {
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

  it('renders current settings, persists valid updates and reloads the runtime', async () => {
    const page = await browser.request(`${BASE}/admin/settings`);
    expect(page.status).toBe(200);
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(page.body).toContain('name="sessionIdleSeconds"');
    expect(page.body).toContain('value="1800"');
    const reload = vi.spyOn(ctx.runtime, 'reloadSettings');

    const updated = await browser.postForm(
      `${BASE}/admin/settings`,
      formFor(csrfOf(page.body), { sessionIdleSeconds: '900', passwordMinLength: '14' }),
    );
    expect(updated.status).toBe(303);
    expect(updated.headers.get('location')).toBe('/admin/settings');
    expect(updated.headers.get('cache-control')).toBe('no-store');
    expect(reload).toHaveBeenCalledTimes(1);

    const settings = await getSettings(pool);
    expect(settings.sessionIdleSeconds).toBe(900);
    expect(settings.passwordMinLength).toBe(14);

    const refreshed = await browser.request(`${BASE}/admin/settings`);
    expect(refreshed.body).toContain('value="900"');
    expect(refreshed.body).toContain('value="14"');

    const audit = await listAudit(pool, { eventType: 'settings.updated' });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0]!.metadata.settingKeys).toEqual(
      expect.arrayContaining(['sessionIdleSeconds', 'passwordMinLength']),
    );
    expect(audit.items[0]!.metadata.changes).toEqual(
      expect.arrayContaining([
        { field: 'sessionIdleSeconds', oldValue: 1800, newValue: 900 },
        { field: 'passwordMinLength', oldValue: 12, newValue: 14 },
      ]),
    );
    expect(audit.items[0]!.metadata.sessionIdleSeconds).toBeUndefined();
    expect(JSON.stringify(audit.items)).not.toContain('Admin-Password');
  });

  it('rejects invalid values without persisting or auditing', async () => {
    const page = await browser.request(`${BASE}/admin/settings`);
    const reload = vi.spyOn(ctx.runtime, 'reloadSettings');
    const bad = await browser.postForm(
      `${BASE}/admin/settings`,
      formFor(csrfOf(page.body), { sessionIdleSeconds: '0' }),
    );
    expect(bad.status).toBe(400);
    expect(bad.headers.get('cache-control')).toBe('no-store');
    expect((await getSettings(pool)).sessionIdleSeconds).toBe(DEFAULT_SETTINGS.sessionIdleSeconds);
    expect(reload).not.toHaveBeenCalled();
    expect((await listAudit(pool, { eventType: 'settings.updated' })).items).toHaveLength(0);
  });

  it('rejects a POST without CSRF', async () => {
    const response = await browser.postForm(`${BASE}/admin/settings`, { sessionIdleSeconds: '900' });
    expect(response.status).toBe(403);
  });
});
