import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  listAudit,
  sanitizeMetadata,
  writeAudit,
  type AuditInput,
} from '../../src/modules/audit/service.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

describe('sanitizeMetadata', () => {
  it('keeps whitelisted business fields and removes sensitive keys at every level', () => {
    const sanitized = sanitizeMetadata({
      reason: 'password_reset',
      targetLabel: 'alice@example.com',
      clientId: 'app_demo',
      count: 3,
      purpose: 'user_activation',
      fingerprint: 'abc123',
      client_secret: 'should-disappear',
      access_token: 'should-disappear',
      password: 'should-disappear',
      Cookie: 'should-disappear',
      Authorization: 'Bearer should-disappear',
      id_assertion: 'should-disappear',
      authorization_code: 'should-disappear',
      unknownField: 'not-whitelisted',
      changes: {
        reason: 'nested-safe',
        password: 'nested-secret',
        code: 'nested-code',
        oldValue: 12,
        newValue: 14,
        other: 'dropped',
      },
      changedKeys: ['passwordMinLength', 'sessionIdleSeconds'],
    });

    expect(sanitized).toEqual({
      reason: 'password_reset',
      targetLabel: 'alice@example.com',
      clientId: 'app_demo',
      count: 3,
      purpose: 'user_activation',
      fingerprint: 'abc123',
      changes: { reason: 'nested-safe', oldValue: 12, newValue: 14 },
      changedKeys: ['passwordMinLength', 'sessionIdleSeconds'],
    });
    expect(JSON.stringify(sanitized)).not.toMatch(
      /client_secret|access_token|password"|cookie|authorization|assertion|"code"/i,
    );
  });

  it('returns an empty object for missing or non-object input', () => {
    expect(sanitizeMetadata(undefined)).toEqual({});
    expect(sanitizeMetadata(null)).toEqual({});
    expect(sanitizeMetadata('text')).toEqual({});
    expect(sanitizeMetadata(['array'])).toEqual({});
  });

  it('drops non-JSON values and limits nesting depth', () => {
    const withNonJsonValues = sanitizeMetadata({
      reason: 'ok',
      fn: () => 'nope',
      count: Number.NaN,
      oldValue: true,
      newValue: null,
    });
    expect(withNonJsonValues).toEqual({ reason: 'ok', oldValue: true, newValue: null });

    let deep: Record<string, unknown> = { reason: 'too-deep' };
    for (let i = 0; i < 8; i += 1) {
      deep = { changes: deep };
    }
    expect(JSON.stringify(sanitizeMetadata({ changes: deep }))).not.toContain('too-deep');
  });
});

describe('audit service', () => {
  let pool: Pool;

  beforeAll(async () => {
    pool = await createTestPool();
  });

  beforeEach(async () => {
    await resetTestDatabase(pool);
  });

  afterEach(async () => {
    await resetTestDatabase(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('writes an audit event and reads it back through listAudit', async () => {
    const adminId = randomUUID();
    const userId = randomUUID();
    await writeAudit(pool, {
      eventType: 'user.created',
      result: 'success',
      actor: {
        type: 'admin',
        id: adminId,
        ip: '203.0.113.10',
        userAgent: 'vitest-agent',
        requestId: 'req-1',
      },
      targetType: 'user',
      targetId: userId,
      clientId: 'app_client',
      metadata: { reason: 'invite', count: 1, targetLabel: 'alice@example.com' },
    });

    const { items, total } = await listAudit(pool, {});
    expect(total).toBe(1);
    expect(items).toHaveLength(1);
    const event = items[0]!;
    expect(event.id).toBeGreaterThan(0);
    expect(event.organizationId).toBe('default');
    expect(event.eventType).toBe('user.created');
    expect(event.result).toBe('success');
    expect(event.actorType).toBe('admin');
    expect(event.actorId).toBe(adminId);
    expect(event.ip).toBe('203.0.113.10');
    expect(event.userAgent).toBe('vitest-agent');
    expect(event.requestId).toBe('req-1');
    expect(event.targetType).toBe('user');
    expect(event.targetId).toBe(userId);
    expect(event.clientId).toBe('app_client');
    expect(event.occurredAt).toBeInstanceOf(Date);
    expect(event.metadata).toEqual({
      reason: 'invite',
      count: 1,
      targetLabel: 'alice@example.com',
    });
  });

  it('sanitizes metadata before persisting it in the database', async () => {
    const input: AuditInput = {
      eventType: 'client.secret_rotated',
      result: 'success',
      actor: { type: 'admin', id: 'admin-1' },
      targetType: 'client',
      targetId: 'client-1',
      clientId: 'app_demo',
      metadata: {
        fingerprint: 'abcd1234',
        client_secret: 'sec_should_never_be_stored',
        access_token: 'should-never-be-stored',
        password: 'should-never-be-stored',
        authorization_code: 'should-never-be-stored',
        nested: { token: 'should-never-be-stored', reason: 'nested' },
      },
    };
    await writeAudit(pool, input);

    const raw = await pool.query<{ metadata: Record<string, unknown> }>(
      'SELECT metadata FROM audit_events',
    );
    expect(raw.rows).toHaveLength(1);
    expect(raw.rows[0]?.metadata).toEqual({ fingerprint: 'abcd1234' });
    expect(JSON.stringify(raw.rows[0]?.metadata)).not.toContain('sec_should_never_be_stored');
    expect(JSON.stringify(raw.rows[0]?.metadata)).not.toContain('should-never-be-stored');

    const { items } = await listAudit(pool, {});
    expect(items[0]?.metadata).toEqual({ fingerprint: 'abcd1234' });
  });

  it('sanitizes metadata on read as well, hiding direct-inserted sensitive fields', async () => {
    await pool.query(
      `INSERT INTO audit_events (event_type, result, actor_type, metadata)
       VALUES ('legacy.event', 'success', 'system', $1::jsonb)`,
      [JSON.stringify({ client_secret: 'raw-secret', reason: 'legacy', targetLabel: 'label' })],
    );

    const { items } = await listAudit(pool, {});
    expect(items).toHaveLength(1);
    expect(items[0]?.metadata).toEqual({ reason: 'legacy', targetLabel: 'label' });
  });

  it('filters by eventType, result, actorId, targetId, clientId, and time range', async () => {
    const base = Date.parse('2026-01-01T00:00:00.000Z');
    const rows: Array<{
      occurredAt: Date;
      eventType: string;
      result: string;
      actorType: string;
      actorId: string | null;
      targetId: string | null;
      clientId: string | null;
    }> = [
      {
        occurredAt: new Date(base + 1000),
        eventType: 'user.login',
        result: 'success',
        actorType: 'user',
        actorId: 'user-1',
        targetId: 'target-a',
        clientId: 'app_a',
      },
      {
        occurredAt: new Date(base + 2000),
        eventType: 'user.login',
        result: 'failure',
        actorType: 'user',
        actorId: 'user-2',
        targetId: 'target-b',
        clientId: 'app_b',
      },
      {
        occurredAt: new Date(base + 3000),
        eventType: 'admin.login',
        result: 'denied',
        actorType: 'admin',
        actorId: 'admin-1',
        targetId: 'target-c',
        clientId: 'app_a',
      },
    ];
    for (const row of rows) {
      await pool.query(
        `INSERT INTO audit_events
           (occurred_at, event_type, result, actor_type, actor_id, target_type, target_id, client_id)
         VALUES ($1, $2, $3, $4, $5, 'user', $6, $7)`,
        [
          row.occurredAt,
          row.eventType,
          row.result,
          row.actorType,
          row.actorId,
          row.targetId,
          row.clientId,
        ],
      );
    }

    expect((await listAudit(pool, { eventType: 'user.login' })).total).toBe(2);
    expect((await listAudit(pool, { eventType: 'user.login', result: 'failure' })).items).toHaveLength(
      1,
    );
    expect((await listAudit(pool, { actorId: 'user-2' })).items[0]?.targetId).toBe('target-b');
    expect((await listAudit(pool, { targetId: 'target-c' })).items[0]?.eventType).toBe('admin.login');
    const byClient = await listAudit(pool, { clientId: 'app_a' });
    expect(byClient.total).toBe(2);
    expect(byClient.items.map((item) => item.eventType)).toEqual(['admin.login', 'user.login']);

    const byRange = await listAudit(pool, {
      from: new Date(base + 1500),
      to: new Date(base + 2500),
    });
    expect(byRange.total).toBe(1);
    expect(byRange.items[0]?.targetId).toBe('target-b');

    const byStrings = await listAudit(pool, {
      from: '2026-01-01T00:00:02.500Z',
      to: '2026-01-01T00:00:03.500Z',
    });
    expect(byStrings.total).toBe(1);
    expect(byStrings.items[0]?.eventType).toBe('admin.login');
  });

  it('orders by occurred_at DESC, id DESC and supports limit/offset with a total', async () => {
    const sameTime = new Date('2026-02-01T12:00:00.000Z');
    const insertedIds: number[] = [];
    for (let i = 0; i < 5; i += 1) {
      const result = await pool.query<{ id: string }>(
        `INSERT INTO audit_events (occurred_at, event_type, result, actor_type)
         VALUES ($1, $2, 'success', 'system') RETURNING id`,
        [sameTime, `event.${i}`],
      );
      insertedIds.push(Number(result.rows[0]?.id));
    }
    await pool.query(
      `INSERT INTO audit_events (occurred_at, event_type, result, actor_type)
       VALUES ($1, 'event.latest', 'success', 'system')`,
      [new Date(sameTime.getTime() + 60_000)],
    );

    const all = await listAudit(pool, {});
    expect(all.total).toBe(6);
    expect(all.items.map((item) => item.eventType)).toEqual([
      'event.latest',
      'event.4',
      'event.3',
      'event.2',
      'event.1',
      'event.0',
    ]);
    expect(all.items.map((item) => item.id).slice(1)).toEqual([...insertedIds].reverse());

    const page = await listAudit(pool, { limit: 2, offset: 1 });
    expect(page.total).toBe(6);
    expect(page.items.map((item) => item.eventType)).toEqual(['event.4', 'event.3']);
  });

  it('defaults limit to 50 and clamps it to at most 200', async () => {
    await pool.query(
      `INSERT INTO audit_events (event_type, result, actor_type)
       SELECT 'bulk.event', 'success', 'system' FROM generate_series(1, 205)`,
    );

    expect((await listAudit(pool, {})).items).toHaveLength(50);
    expect((await listAudit(pool, { limit: 500 })).items).toHaveLength(200);
    expect((await listAudit(pool, { limit: 0 })).items).toHaveLength(1);
    expect((await listAudit(pool, { limit: -10 })).items).toHaveLength(1);
    expect((await listAudit(pool, { offset: -5 })).items).toHaveLength(50);
  });

  it('rejects UPDATE and DELETE through the append-only trigger', async () => {
    await writeAudit(pool, {
      eventType: 'audit.test',
      result: 'success',
      actor: { type: 'system' },
      metadata: { reason: 'append-only' },
    });
    const row = await pool.query<{ id: string }>('SELECT id FROM audit_events LIMIT 1');
    const id = row.rows[0]!.id;

    await expect(
      pool.query(`UPDATE audit_events SET event_type = 'tampered' WHERE id = $1`, [id]),
    ).rejects.toThrow(/append-only/i);
    await expect(pool.query('DELETE FROM audit_events WHERE id = $1', [id])).rejects.toThrow(
      /append-only/i,
    );

    const remaining = await pool.query<{ event_type: string }>(
      'SELECT event_type FROM audit_events WHERE id = $1',
      [id],
    );
    expect(remaining.rows).toHaveLength(1);
    expect(remaining.rows[0]?.event_type).toBe('audit.test');
  });
});
