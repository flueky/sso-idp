import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { activateAdminWithToken, bootstrapFirstAdmin } from '../../src/modules/admins/service.js';
import type { AuditActor } from '../../src/modules/audit/service.js';
import { writeAudit } from '../../src/modules/audit/service.js';
import { createTestApp, type TestAppContext } from '../helpers/app.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';
import {
  createInjectFetch,
  parseLoginForm,
  TestBrowser,
  type BrowserResponse,
} from '../helpers/oidc.js';

const BASE = 'https://idp.test';
const PASSWORD = 'Admin-Password-123456';
const systemActor: AuditActor = { type: 'system', id: null };

describe('admin audit console', () => {
  let pool: Pool;
  let ctx: TestAppContext;
  let browser: TestBrowser;

  async function loginAdmin(): Promise<BrowserResponse> {
    const page = await browser.request(`${BASE}/admin/login`);
    expect(page.status).toBe(200);
    const form = parseLoginForm(page.body);
    return browser.postForm(new URL(form.action, BASE).href, {
      _csrf: form.csrf,
      email: 'root@example.com',
      password: PASSWORD,
    });
  }

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
    const issued = await bootstrapFirstAdmin(pool, 'root@example.com', systemActor);
    await activateAdminWithToken(pool, issued.token, PASSWORD, systemActor);
    ctx = await createTestApp(pool);
    browser = new TestBrowser(createInjectFetch(ctx.app));
    expect((await loginAdmin()).status).toBe(303);
  });

  afterEach(async () => {
    await ctx.app.close();
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('lists only audit events matching eventType and result filters', async () => {
    await writeAudit(pool, {
      eventType: 'user.login',
      result: 'failure',
      actor: { type: 'user', id: 'user-1' },
      targetId: 'target-failure',
      clientId: 'app_fail',
      metadata: { reason: 'bad_password' },
    });
    await writeAudit(pool, {
      eventType: 'user.login',
      result: 'success',
      actor: { type: 'user', id: 'user-2' },
      targetId: 'target-success',
    });
    await writeAudit(pool, {
      eventType: 'admin.login',
      result: 'failure',
      actor: { type: 'admin', id: 'admin-1' },
      targetId: 'target-admin',
    });

    const page = await browser.request(`${BASE}/admin/audit?eventType=user.login&result=failure`);
    expect(page.status).toBe(200);
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(page.body).toContain('target-failure');
    expect(page.body).not.toContain('target-success');
    expect(page.body).not.toContain('target-admin');
  });

  it('shows sanitized metadata on the detail page and never prints filtered secrets', async () => {
    const inserted = await pool.query<{ id: string }>(
      `INSERT INTO audit_events (event_type, result, actor_type, metadata)
       VALUES ('client.secret_rotated', 'success', 'system', $1::jsonb) RETURNING id`,
      [
        JSON.stringify({
          reason: 'rotation',
          count: 2,
          client_secret: 'RAW-SECRET-XYZ',
          access_token: 'RAW-TOKEN-XYZ',
          nested: { password: 'RAW-PASSWORD-XYZ' },
        }),
      ],
    );
    const id = inserted.rows[0]!.id;

    const page = await browser.request(`${BASE}/admin/audit/${id}`);
    expect(page.status).toBe(200);
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(page.body).toContain('client.secret_rotated');
    expect(page.body).toContain('rotation');
    expect(page.body).not.toContain('RAW-SECRET-XYZ');
    expect(page.body).not.toContain('RAW-TOKEN-XYZ');
    expect(page.body).not.toContain('RAW-PASSWORD-XYZ');
    expect(page.body).not.toContain('client_secret');
    expect(page.body).not.toContain('access_token');
    expect(page.body).not.toContain('password');
  });

  it('paginates the audit list at 50 events per page', async () => {
    await pool.query(
      `INSERT INTO audit_events (event_type, result, actor_type, target_id)
       SELECT 'page.event', 'success', 'system', 't-' || lpad(g::text, 2, '0')
         FROM generate_series(1, 55) g`,
    );

    const first = await browser.request(`${BASE}/admin/audit?eventType=page.event&page=1`);
    expect(first.status).toBe(200);
    expect(first.body).toContain('t-55');
    expect(first.body).toContain('t-06');
    expect(first.body).not.toContain('t-05');

    const second = await browser.request(`${BASE}/admin/audit?eventType=page.event&page=2`);
    expect(second.status).toBe(200);
    expect(second.body).toContain('t-05');
    expect(second.body).toContain('t-01');
    expect(second.body).not.toContain('t-55');
  });

  it('filters by from/to in both ISO and datetime-local forms', async () => {
    await pool.query(
      `INSERT INTO audit_events (occurred_at, event_type, result, actor_type, target_id)
       VALUES ($1, 'time.event', 'success', 'system', 'in-range-event')`,
      [new Date('2026-06-01T12:00:00.000Z')],
    );
    await pool.query(
      `INSERT INTO audit_events (occurred_at, event_type, result, actor_type, target_id)
       VALUES ($1, 'time.event', 'success', 'system', 'out-of-range-event')`,
      [new Date('2027-06-01T12:00:00.000Z')],
    );

    const iso = await browser.request(
      `${BASE}/admin/audit?eventType=time.event&from=2026-01-01T00:00:00.000Z&to=2026-12-31T23:59:00.000Z`,
    );
    expect(iso.status).toBe(200);
    expect(iso.body).toContain('in-range-event');
    expect(iso.body).not.toContain('out-of-range-event');

    const local = await browser.request(
      `${BASE}/admin/audit?eventType=time.event&from=2026-01-01T00:00&to=2026-12-31T23:59`,
    );
    expect(local.status).toBe(200);
    expect(local.body).toContain('in-range-event');
    expect(local.body).not.toContain('out-of-range-event');
  });

  it('returns 400 for impossible datetime values without querying audit events', async () => {
    const querySpy = vi.spyOn(pool, 'query');
    try {
      for (const field of ['from', 'to']) {
        const response = await browser.request(
          `${BASE}/admin/audit?${field}=2026-13-45T99%3A99`,
        );
        expect(response.status).toBe(400);
        expect(response.headers.get('cache-control')).toBe('no-store');
        expect(response.body).not.toMatch(/internal_server_error|RangeError|Invalid time value/i);
      }

      const auditQueries = querySpy.mock.calls.filter(
        ([sql]) => typeof sql === 'string' && sql.includes('audit_events'),
      );
      expect(auditQueries).toEqual([]);
    } finally {
      querySpy.mockRestore();
    }
  });

  it('redirects anonymous audit requests to the admin login page', async () => {
    const anonymous = new TestBrowser(createInjectFetch(ctx.app));
    const response = await anonymous.request(`${BASE}/admin/audit`);
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('/admin/login');
  });

  it('rejects malformed audit filters with a 400 page', async () => {
    const response = await browser.request(`${BASE}/admin/audit?result=not-a-result`);
    expect(response.status).toBe(400);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.body).not.toContain('not-a-result');
  });
});
