import { createHash, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createUser } from '../../src/modules/accounts/users.js';
import { listAudit, type AuditActor } from '../../src/modules/audit/service.js';
import { DEFAULT_SETTINGS } from '../../src/modules/settings/service.js';
import {
  expireInactiveUserSessions,
  getUserSessionByProviderUid,
  isUserSessionActive,
  listUserSessions,
  recordProviderSessionSaved,
  revokeSessionByUid,
  revokeUserSessions,
  touchUserSession,
  type UserSession,
} from '../../src/modules/sessions/user-sessions.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

const systemActor: AuditActor = { type: 'system', id: null };
const ACTOR_ID = '00000000-0000-0000-0000-000000000001';
const T0 = new Date('2026-12-21T00:00:00.000Z');
const IDLE_MS = 1800 * 1000;
const ABSOLUTE_MS = 28800 * 1000;

function at(offsetMs: number): Date {
  return new Date(T0.getTime() + offsetMs);
}

function adminActor(): AuditActor {
  return {
    type: 'admin',
    id: ACTOR_ID,
    ip: '203.0.113.90',
    userAgent: 'vitest-admin',
    requestId: 'req-user-session',
  };
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

async function createTestUser(pool: Pool, email: string) {
  return createUser(pool, { email, displayName: 'Session User' }, systemActor);
}

interface OidcModelSeed {
  model: string;
  id: string;
  uid?: string;
  accountId?: string;
  grantId?: string;
}

async function seedOidcModel(pool: Pool, seed: OidcModelSeed): Promise<void> {
  await pool.query(
    `INSERT INTO oidc_models (model, id_hash, payload, grant_id, uid, account_id)
     VALUES ($1, $2, $3::jsonb, $4, $5, $6)`,
    [
      seed.model,
      sha256Hex(seed.id),
      JSON.stringify({
        uid: seed.uid ?? null,
        accountId: seed.accountId ?? null,
        grantId: seed.grantId ?? null,
      }),
      seed.grantId ?? null,
      seed.uid ?? null,
      seed.accountId ?? null,
    ],
  );
}

describe('user sessions', () => {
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

  it('records a provider session once and keeps created/absolute expiry on later saves', async () => {
    const user = await createTestUser(pool, 'alice@example.com');

    await recordProviderSessionSaved(
      pool,
      {
        providerUid: 'provider-session-1',
        userId: user.id,
        ip: '203.0.113.10',
        userAgent: 'UA/1',
      },
      T0,
    );

    const created = await getUserSessionByProviderUid(pool, 'provider-session-1');
    expect(created).not.toBeNull();
    expect(created!.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    expect(created!.userId).toBe(user.id);
    expect(created!.providerUid).toBe('provider-session-1');
    expect(created!.createdAt.toISOString()).toBe(T0.toISOString());
    expect(created!.lastSeenAt.toISOString()).toBe(T0.toISOString());
    expect(created!.absoluteExpiresAt.toISOString()).toBe(at(ABSOLUTE_MS).toISOString());
    expect(created!.revokedAt).toBeNull();
    expect(created!.revokeReason).toBeNull();
    expect(created!.ip).toBe('203.0.113.10');
    expect(created!.userAgent).toBe('UA/1');

    const later = at(10 * 60 * 1000);
    await recordProviderSessionSaved(
      pool,
      {
        providerUid: 'provider-session-1',
        userId: user.id,
        ip: '203.0.113.99',
        userAgent: 'UA/other',
      },
      later,
    );

    const updated = await getUserSessionByProviderUid(pool, 'provider-session-1');
    expect(updated!.id).toBe(created!.id);
    expect(updated!.createdAt.toISOString()).toBe(T0.toISOString());
    expect(updated!.absoluteExpiresAt.toISOString()).toBe(at(ABSOLUTE_MS).toISOString());
    expect(updated!.lastSeenAt.toISOString()).toBe(later.toISOString());
    expect(updated!.ip).toBe('203.0.113.10');
    expect(updated!.userAgent).toBe('UA/1');

    const count = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM user_sessions',
    );
    expect(count.rows[0]?.count).toBe(1);
    await expect(getUserSessionByProviderUid(pool, 'missing-uid')).resolves.toBeNull();
  });

  it('treats the exact idle and absolute expiry boundaries as inactive', () => {
    const base: UserSession = {
      id: randomUUID(),
      userId: randomUUID(),
      providerUid: 'boundary-session',
      createdAt: T0,
      lastSeenAt: T0,
      absoluteExpiresAt: at(ABSOLUTE_MS),
      revokedAt: null,
      revokeReason: null,
      ip: null,
      userAgent: null,
    };

    expect(isUserSessionActive(base, DEFAULT_SETTINGS, at(IDLE_MS - 1))).toBe(true);
    expect(isUserSessionActive(base, DEFAULT_SETTINGS, at(IDLE_MS))).toBe(false);

    const recentlySeen = { ...base, lastSeenAt: at(ABSOLUTE_MS - 1000) };
    expect(isUserSessionActive(recentlySeen, DEFAULT_SETTINGS, at(ABSOLUTE_MS - 1))).toBe(true);
    expect(isUserSessionActive(recentlySeen, DEFAULT_SETTINGS, at(ABSOLUTE_MS))).toBe(false);

    const revoked = { ...base, revokedAt: at(1), revokeReason: 'admin_revoked' };
    expect(isUserSessionActive(revoked, DEFAULT_SETTINGS, at(1))).toBe(false);
  });

  it('refreshes last_seen_at on touch and rejects idle, absolute, and revoked sessions', async () => {
    const user = await createTestUser(pool, 'alice@example.com');
    await recordProviderSessionSaved(pool, { providerUid: 'sess-touch', userId: user.id }, T0);

    await expect(touchUserSession(pool, 'unknown-uid', at(1000))).resolves.toBeNull();

    const seenAt = at(10 * 60 * 1000);
    const touched = await touchUserSession(pool, 'sess-touch', seenAt);
    expect(touched).not.toBeNull();
    expect(touched!.lastSeenAt.toISOString()).toBe(seenAt.toISOString());
    expect(touched!.absoluteExpiresAt.toISOString()).toBe(at(ABSOLUTE_MS).toISOString());
    expect(
      (await getUserSessionByProviderUid(pool, 'sess-touch'))!.lastSeenAt.toISOString(),
    ).toBe(seenAt.toISOString());

    const idleBoundary = new Date(seenAt.getTime() + IDLE_MS);
    await expect(touchUserSession(pool, 'sess-touch', idleBoundary)).resolves.toBeNull();
    expect(
      (await getUserSessionByProviderUid(pool, 'sess-touch'))!.lastSeenAt.toISOString(),
    ).toBe(seenAt.toISOString());

    const justBeforeIdle = new Date(idleBoundary.getTime() - 1);
    const refreshed = await touchUserSession(pool, 'sess-touch', justBeforeIdle);
    expect(refreshed).not.toBeNull();
    expect(refreshed!.lastSeenAt.toISOString()).toBe(justBeforeIdle.toISOString());

    await recordProviderSessionSaved(pool, { providerUid: 'sess-abs', userId: user.id }, T0);
    await recordProviderSessionSaved(
      pool,
      { providerUid: 'sess-abs', userId: user.id },
      at(ABSOLUTE_MS - 1000),
    );
    await expect(
      touchUserSession(pool, 'sess-abs', at(ABSOLUTE_MS - 1)),
    ).resolves.not.toBeNull();
    await expect(touchUserSession(pool, 'sess-abs', at(ABSOLUTE_MS))).resolves.toBeNull();
    expect(
      (await getUserSessionByProviderUid(pool, 'sess-abs'))!.lastSeenAt.toISOString(),
    ).toBe(at(ABSOLUTE_MS - 1).toISOString());

    await recordProviderSessionSaved(pool, { providerUid: 'sess-revoked', userId: user.id }, T0);
    await revokeSessionByUid(pool, 'sess-revoked', 'admin_revoked', adminActor(), at(1000));
    await expect(touchUserSession(pool, 'sess-revoked', at(2000))).resolves.toBeNull();
    const revoked = await getUserSessionByProviderUid(pool, 'sess-revoked');
    expect(revoked!.revokedAt?.toISOString()).toBe(at(1000).toISOString());
    expect(revoked!.revokeReason).toBe('admin_revoked');
  });

  it('lists sessions newest first and filters activeOnly at the supplied time', async () => {
    const alice = await createTestUser(pool, 'alice@example.com');
    const bob = await createTestUser(pool, 'bob@example.com');
    await recordProviderSessionSaved(pool, { providerUid: 'alice-1', userId: alice.id }, T0);
    await recordProviderSessionSaved(pool, { providerUid: 'alice-2', userId: alice.id }, at(1000));
    await recordProviderSessionSaved(pool, { providerUid: 'bob-1', userId: bob.id }, at(2000));

    const all = await listUserSessions(pool, {});
    expect(all.map((session) => session.providerUid)).toEqual(['bob-1', 'alice-2', 'alice-1']);

    const aliceSessions = await listUserSessions(pool, { userId: alice.id });
    expect(aliceSessions.map((session) => session.providerUid)).toEqual(['alice-2', 'alice-1']);

    await revokeSessionByUid(pool, 'alice-1', 'admin_revoked', adminActor(), at(3000));

    const activeJustBeforeIdle = await listUserSessions(pool, {
      userId: alice.id,
      activeOnly: true,
      now: new Date(at(1000).getTime() + IDLE_MS - 1),
    });
    expect(activeJustBeforeIdle.map((session) => session.providerUid)).toEqual(['alice-2']);

    const activeAtIdleBoundary = await listUserSessions(pool, {
      userId: alice.id,
      activeOnly: true,
      now: new Date(at(1000).getTime() + IDLE_MS),
    });
    expect(activeAtIdleBoundary).toEqual([]);

    const bobActiveJustBefore = await listUserSessions(pool, {
      userId: bob.id,
      activeOnly: true,
      now: new Date(at(2000).getTime() + IDLE_MS - 1),
    });
    expect(bobActiveJustBefore.map((session) => session.providerUid)).toEqual(['bob-1']);

    const bobActiveAtBoundary = await listUserSessions(pool, {
      userId: bob.id,
      activeOnly: true,
      now: new Date(at(2000).getTime() + IDLE_MS),
    });
    expect(bobActiveAtBoundary).toEqual([]);

    await expect(listUserSessions(pool, { userId: 'not-a-uuid' })).resolves.toEqual([]);
  });

  it('revokes one session, deletes its uid from oidc_models, keeps other uids, and audits', async () => {
    const user = await createTestUser(pool, 'alice@example.com');
    const actor = adminActor();
    await recordProviderSessionSaved(pool, { providerUid: 'uid-a', userId: user.id }, T0);
    await recordProviderSessionSaved(pool, { providerUid: 'uid-b', userId: user.id }, T0);

    await seedOidcModel(pool, {
      model: 'Session',
      id: 'id-s1',
      uid: 'uid-a',
      accountId: user.id,
    });
    await seedOidcModel(pool, {
      model: 'AuthorizationCode',
      id: 'id-c1',
      uid: 'uid-a',
      accountId: user.id,
    });
    await seedOidcModel(pool, { model: 'Interaction', id: 'id-i1', uid: 'uid-a' });
    await seedOidcModel(pool, {
      model: 'Session',
      id: 'id-s2',
      uid: 'uid-b',
      accountId: user.id,
    });
    await seedOidcModel(pool, {
      model: 'Grant',
      id: 'id-g1',
      grantId: 'grant-1',
      accountId: user.id,
    });

    const revokedAt = at(5000);
    await revokeSessionByUid(pool, 'uid-a', 'admin_revoked', actor, revokedAt);

    const revoked = await getUserSessionByProviderUid(pool, 'uid-a');
    expect(revoked!.revokedAt?.toISOString()).toBe(revokedAt.toISOString());
    expect(revoked!.revokeReason).toBe('admin_revoked');
    await expect(touchUserSession(pool, 'uid-a', at(6000))).resolves.toBeNull();
    expect((await getUserSessionByProviderUid(pool, 'uid-b'))!.revokedAt).toBeNull();

    const remaining = await pool.query<{ model: string; uid: string | null }>(
      'SELECT model, uid FROM oidc_models ORDER BY model, uid',
    );
    expect(remaining.rows).toEqual([
      { model: 'Grant', uid: null },
      { model: 'Session', uid: 'uid-b' },
    ]);

    const audit = await listAudit(pool, { eventType: 'session.revoked' });
    expect(audit.items).toHaveLength(1);
    const event = audit.items[0]!;
    expect(event.result).toBe('success');
    expect(event.actorType).toBe('admin');
    expect(event.actorId).toBe(ACTOR_ID);
    expect(event.targetType).toBe('user_session');
    expect(event.targetId).toBe(revoked!.id);
    expect(event.metadata).toEqual({
      userId: user.id,
      sessionId: revoked!.id,
      reason: 'admin_revoked',
    });

    await revokeSessionByUid(pool, 'uid-a', 'again', actor, at(7000));
    await revokeSessionByUid(pool, 'missing-uid', 'again', actor, at(7000));
    const after = await getUserSessionByProviderUid(pool, 'uid-a');
    expect(after!.revokedAt?.toISOString()).toBe(revokedAt.toISOString());
    expect(after!.revokeReason).toBe('admin_revoked');
    expect((await listAudit(pool, { eventType: 'session.revoked' })).items).toHaveLength(1);
  });

  it('revokes remaining user sessions, deletes all account oidc_models, keeps other users, and audits count', async () => {
    const alice = await createTestUser(pool, 'alice@example.com');
    const bob = await createTestUser(pool, 'bob@example.com');
    const actor = adminActor();
    await recordProviderSessionSaved(pool, { providerUid: 'alice-1', userId: alice.id }, T0);
    await recordProviderSessionSaved(pool, { providerUid: 'alice-2', userId: alice.id }, at(1000));
    await recordProviderSessionSaved(pool, { providerUid: 'bob-1', userId: bob.id }, at(2000));

    await revokeSessionByUid(pool, 'alice-1', 'user_revoked', actor, at(3000));

    await seedOidcModel(pool, {
      model: 'Session',
      id: 'id-s-a',
      uid: 'alice-2',
      accountId: alice.id,
    });
    await seedOidcModel(pool, {
      model: 'Grant',
      id: 'id-g-a',
      grantId: 'grant-a',
      accountId: alice.id,
    });
    await seedOidcModel(pool, {
      model: 'AuthorizationCode',
      id: 'id-c-a',
      uid: 'alice-2',
      accountId: alice.id,
    });
    await seedOidcModel(pool, {
      model: 'Session',
      id: 'id-s-b',
      uid: 'bob-1',
      accountId: bob.id,
    });

    const revokedAt = at(6000);
    const count = await revokeUserSessions(pool, alice.id, 'password_reset', actor, revokedAt);
    expect(count).toBe(1);

    const alice1 = await getUserSessionByProviderUid(pool, 'alice-1');
    expect(alice1!.revokedAt?.toISOString()).toBe(at(3000).toISOString());
    expect(alice1!.revokeReason).toBe('user_revoked');
    const alice2 = await getUserSessionByProviderUid(pool, 'alice-2');
    expect(alice2!.revokedAt?.toISOString()).toBe(revokedAt.toISOString());
    expect(alice2!.revokeReason).toBe('password_reset');
    expect((await getUserSessionByProviderUid(pool, 'bob-1'))!.revokedAt).toBeNull();

    const aliceModels = await pool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM oidc_models WHERE account_id = $1',
      [alice.id],
    );
    expect(aliceModels.rows[0]?.count).toBe(0);
    const remaining = await pool.query<{ model: string; account_id: string | null }>(
      'SELECT model, account_id FROM oidc_models',
    );
    expect(remaining.rows).toEqual([{ model: 'Session', account_id: bob.id }]);

    const audit = await listAudit(pool, { eventType: 'session.revoked' });
    expect(audit.items).toHaveLength(2);
    const batch = audit.items.find((item) => item.metadata.count !== undefined);
    expect(batch).toBeDefined();
    expect(batch!.result).toBe('success');
    expect(batch!.actorType).toBe('admin');
    expect(batch!.actorId).toBe(ACTOR_ID);
    expect(batch!.targetType).toBe('user');
    expect(batch!.targetId).toBe(alice.id);
    expect(batch!.metadata).toEqual({
      count: 1,
      reason: 'password_reset',
    });

    await expect(revokeUserSessions(pool, alice.id, 'again', actor, at(7000))).resolves.toBe(0);
    expect((await listAudit(pool, { eventType: 'session.revoked' })).items).toHaveLength(2);
    await expect(revokeUserSessions(pool, 'not-a-uuid', 'again', actor, at(7000))).resolves.toBe(0);
  });

  it('expires only inactive sessions, removes matching oidc models, and audits session.expired', async () => {
    const alice = await createTestUser(pool, 'alice@example.com');
    const bob = await createTestUser(pool, 'bob@example.com');
    const actor = adminActor();
    const checkNow = at(ABSOLUTE_MS);
    const checkNowMs = checkNow.getTime();

    await recordProviderSessionSaved(
      pool,
      { providerUid: 'idle-session', userId: alice.id },
      new Date(checkNowMs - IDLE_MS - 1000),
    );
    await recordProviderSessionSaved(pool, { providerUid: 'absolute-session', userId: alice.id }, T0);
    await recordProviderSessionSaved(
      pool,
      { providerUid: 'revoked-session', userId: alice.id },
      new Date(checkNowMs - 10 * 60 * 1000),
    );
    await recordProviderSessionSaved(
      pool,
      { providerUid: 'active-session', userId: bob.id },
      new Date(checkNowMs - 60 * 1000),
    );
    await recordProviderSessionSaved(
      pool,
      { providerUid: 'boundary-session', userId: bob.id },
      new Date(checkNowMs - IDLE_MS),
    );

    // Keep absolute-session recently seen while its fixed absolute expiry equals checkNow.
    await recordProviderSessionSaved(
      pool,
      { providerUid: 'absolute-session', userId: alice.id },
      new Date(checkNowMs - 1000),
    );
    await revokeSessionByUid(
      pool,
      'revoked-session',
      'admin_revoked',
      actor,
      new Date(checkNowMs - 5 * 60 * 1000),
    );

    await seedOidcModel(pool, { model: 'Session', id: 'id-idle', uid: 'idle-session' });
    await seedOidcModel(pool, {
      model: 'AuthorizationCode',
      id: 'id-idle-code',
      uid: 'idle-session',
    });
    await seedOidcModel(pool, {
      model: 'Interaction',
      id: 'id-idle-interaction',
      uid: 'idle-session',
    });
    await seedOidcModel(pool, { model: 'Session', id: 'id-abs', uid: 'absolute-session' });
    await seedOidcModel(pool, { model: 'Session', id: 'id-boundary', uid: 'boundary-session' });
    await seedOidcModel(pool, {
      model: 'Session',
      id: 'id-active',
      uid: 'active-session',
      accountId: bob.id,
    });
    await seedOidcModel(pool, { model: 'Session', id: 'id-unrelated', uid: 'unrelated-uid' });
    await seedOidcModel(pool, {
      model: 'Grant',
      id: 'id-grant',
      grantId: 'grant-keep',
      accountId: alice.id,
    });

    const expiredUids = ['absolute-session', 'boundary-session', 'idle-session'];
    const expired = await expireInactiveUserSessions(pool, checkNow);
    expect(expired).toBe(3);

    const expiredSessions: UserSession[] = [];
    for (const uid of expiredUids) {
      const session = await getUserSessionByProviderUid(pool, uid);
      expect(session).not.toBeNull();
      expect(session!.revokedAt?.toISOString()).toBe(checkNow.toISOString());
      expect(session!.revokeReason).toBe('expired');
      expiredSessions.push(session!);
    }
    expect((await getUserSessionByProviderUid(pool, 'active-session'))!.revokedAt).toBeNull();
    const alreadyRevoked = await getUserSessionByProviderUid(pool, 'revoked-session');
    expect(alreadyRevoked!.revokedAt?.toISOString()).toBe(
      new Date(checkNowMs - 5 * 60 * 1000).toISOString(),
    );
    expect(alreadyRevoked!.revokeReason).toBe('admin_revoked');

    const remaining = await pool.query<{ model: string; uid: string | null }>(
      'SELECT model, uid FROM oidc_models ORDER BY model, uid',
    );
    expect(remaining.rows).toEqual([
      { model: 'Grant', uid: null },
      { model: 'Session', uid: 'active-session' },
      { model: 'Session', uid: 'unrelated-uid' },
    ]);

    const audit = await listAudit(pool, { eventType: 'session.expired' });
    expect(audit.items).toHaveLength(3);
    expect(audit.items.map((item) => item.targetId).sort()).toEqual(
      expiredSessions.map((session) => session.id).sort(),
    );
    for (const item of audit.items) {
      expect(item.result).toBe('success');
      expect(item.actorType).toBe('system');
      expect(item.actorId).toBeNull();
      expect(item.targetType).toBe('user_session');
      expect(item.metadata).toMatchObject({ reason: 'expired' });
      expect(typeof item.metadata.userId).toBe('string');
      expect(typeof item.metadata.sessionId).toBe('string');
    }

    await expect(expireInactiveUserSessions(pool, checkNow)).resolves.toBe(0);
    expect((await listAudit(pool, { eventType: 'session.expired' })).items).toHaveLength(3);
  });
});
