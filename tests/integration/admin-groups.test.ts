import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  activateAdminWithToken,
  bootstrapFirstAdmin,
} from '../../src/modules/admins/service.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import {
  addGroupMember,
  createGroup,
  getGroupWithMembers,
  listGroups,
} from '../../src/modules/groups/service.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import { createInjectFetch, parseLoginForm, seedUser, TestBrowser, type BrowserResponse } from '../helpers/oidc.js';

const systemActor: AuditActor = { type: 'system', id: null };
const BASE = 'https://idp.test';
const ADMIN_PASSWORD = 'Admin-Password-123456';

function csrfOf(html: string): string {
  const match = /name="_csrf"\s+value="([^"]+)"/.exec(html);
  if (!match) throw new Error('csrf field not found');
  return match[1]!;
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

describe('admin console group management', () => {
  let pool: Pool;
  let ctx: TestAppContext;
  let browser: TestBrowser;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    const issued = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);
    await activateAdminWithToken(pool, issued.token, ADMIN_PASSWORD, systemActor);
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

  it('creates a group, rejects a duplicate name, and lists groups', async () => {
    const list = await browser.request(`${BASE}/admin/groups`);
    expect(list.status).toBe(200);
    expect(list.body).toContain('分组管理');
    const newPage = await browser.request(`${BASE}/admin/groups/new`);
    const csrf = csrfOf(newPage.body);
    const created = await browser.postForm(`${BASE}/admin/groups/new`, {
      _csrf: csrf,
      name: 'Engineering',
      description: 'Engineering team',
    });
    expect(created.status).toBe(303);
    const location = created.headers.get('location')!;
    expect(location).toMatch(/^\/admin\/groups\/[0-9a-f-]{36}$/);

    const detail = await browser.request(`${BASE}${location}`);
    expect(detail.status).toBe(200);
    expect(detail.body).toContain('Engineering');

    const duplicate = await browser.postForm(`${BASE}/admin/groups/new`, {
      _csrf: csrf,
      name: 'Engineering',
    });
    expect(duplicate.status).toBe(400);
    expect(await listGroups(pool)).toHaveLength(1);
    const audit = await listAudit(pool, { eventType: 'group.created' });
    expect(audit.items).toHaveLength(1);
  });

  it('adds and removes members and maps member errors to 400/404', async () => {
    const group = await createGroup(pool, { name: 'Team' }, systemActor);
    const first = await seedUser(pool, { email: 'member-a@example.com' });
    const second = await seedUser(pool, { email: 'member-b@example.com' });
    const detailUrl = `${BASE}/admin/groups/${group.id}`;
    const csrf = csrfOf((await browser.request(detailUrl)).body);

    const added = await browser.postForm(`${BASE}/admin/groups/${group.id}/members`, {
      _csrf: csrf,
      userId: first.user.id,
    });
    expect(added.status).toBe(303);
    expect(added.headers.get('location')).toBe(`/admin/groups/${group.id}`);
    expect((await getGroupWithMembers(pool, group.id)).members.map((member) => member.id)).toContain(
      first.user.id,
    );

    const duplicate = await browser.postForm(`${BASE}/admin/groups/${group.id}/members`, {
      _csrf: csrf,
      userId: first.user.id,
    });
    expect(duplicate.status).toBe(400);

    const removed = await browser.postForm(
      `${BASE}/admin/groups/${group.id}/members/${first.user.id}/delete`,
      { _csrf: csrf },
    );
    expect(removed.status).toBe(303);
    expect((await getGroupWithMembers(pool, group.id)).members).toHaveLength(0);

    const missing = await browser.postForm(
      `${BASE}/admin/groups/${group.id}/members/${second.user.id}/delete`,
      { _csrf: csrf },
    );
    expect(missing.status).toBe(404);
  });

  it('requires DELETE confirmation before deleting a group', async () => {
    const group = await createGroup(pool, { name: 'Doomed' }, systemActor);
    const confirm = await browser.request(`${BASE}/admin/groups/${group.id}/delete`);
    expect(confirm.status).toBe(200);
    expect(confirm.body).toContain('DELETE');
    const csrf = csrfOf(confirm.body);

    const missing = await browser.postForm(`${BASE}/admin/groups/${group.id}/delete`, {
      _csrf: csrf,
      confirm: 'delete',
    });
    expect(missing.status).toBe(400);
    expect((await listGroups(pool)).map((item) => item.id)).toContain(group.id);

    const removed = await browser.postForm(`${BASE}/admin/groups/${group.id}/delete`, {
      _csrf: csrf,
      confirm: 'DELETE',
    });
    expect(removed.status).toBe(303);
    expect(removed.headers.get('location')).toBe('/admin/groups');
    expect((await listGroups(pool)).map((item) => item.id)).not.toContain(group.id);
    const audit = await listAudit(pool, { eventType: 'group.deleted', targetId: group.id });
    expect(audit.items).toHaveLength(1);
  });

  it('updates a group name and description', async () => {
    const group = await createGroup(pool, { name: 'Old' }, systemActor);
    const detail = await browser.request(`${BASE}/admin/groups/${group.id}`);
    const updated = await browser.postForm(`${BASE}/admin/groups/${group.id}`, {
      _csrf: csrfOf(detail.body),
      name: 'New',
      description: 'Updated description',
    });
    expect(updated.status).toBe(303);
    expect(updated.headers.get('location')).toBe(`/admin/groups/${group.id}`);
    const stored = (await listGroups(pool)).find((item) => item.id === group.id)!;
    expect(stored.name).toBe('New');
    expect(stored.description).toBe('Updated description');
  });

  it('returns 403 for group mutations without CSRF', async () => {
    const response = await browser.postForm(`${BASE}/admin/groups/new`, { name: 'NoCsrf' });
    expect(response.status).toBe(403);
    expect(await listGroups(pool)).toHaveLength(0);
  });

  it('escapes group and member names and never renders password hashes', async () => {
    const name = '<script>alert(1)</script>';
    const group = await createGroup(pool, { name }, systemActor);
    const seeded = await seedUser(pool, {
      email: 'xss@example.com',
      displayName: '<img src=x onerror=alert(1)>',
    });
    await addGroupMember(pool, group.id, seeded.user.id, systemActor);

    const list = await browser.request(`${BASE}/admin/groups`);
    expect(list.body).not.toContain(name);
    expect(list.body).toContain('&lt;script&gt;');

    const detail = await browser.request(`${BASE}/admin/groups/${group.id}`);
    expect(detail.body).not.toContain(name);
    expect(detail.body).not.toContain('<img src=x onerror=alert(1)>');
    expect(detail.body).toContain('&lt;script&gt;');
    expect(detail.body).not.toContain(seeded.user.passwordHash!);
    expect(JSON.stringify(await getGroupWithMembers(pool, group.id))).toContain(
      seeded.user.passwordHash!,
    );
  });
});
