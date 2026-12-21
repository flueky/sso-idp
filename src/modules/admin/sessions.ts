import type { FastifyInstance, FastifyReply } from 'fastify';
import { z } from 'zod';
import {
  isUserSessionActive,
  listUserSessions,
  revokeSessionByUid,
  revokeUserSessions,
} from '../sessions/user-sessions.js';
import { getSettings } from '../settings/service.js';
import {
  adminActor,
  createAdminContext,
  pathToken,
  preparePage,
  queryFlag,
  queryString,
  renderAdminError,
  renderAdminPage,
  type AdminRouteDeps,
} from './views.js';

const REVOKE_REASON = 'admin_revoked';
const LIST_ERROR = '请求无效，请检查筛选条件。';
const filterSchema = z.object({
  q: z.string().max(200).optional().default(''),
  activeOnly: z.boolean().optional().default(false),
});

function redirectToList(reply: FastifyReply): FastifyReply {
  preparePage(reply);
  return reply.code(303).header('location', '/admin/sessions').send();
}

/** Admin console ledger view for SSO sessions plus single-session and per-user revocation. */
export function registerAdminSessionRoutes(app: FastifyInstance, deps: AdminRouteDeps): void {
  const ctx = createAdminContext(deps);

  app.get('/admin/sessions', async (request, reply) => {
    const filter = filterSchema.safeParse({
      q: queryString(request, 'q'),
      activeOnly: queryFlag(request, 'active'),
    });
    if (!filter.success) {
      return renderAdminError(ctx, request, reply, 400, LIST_ERROR);
    }
    const sessions = await listUserSessions(ctx.pool);
    const settings = await getSettings(ctx.pool);
    const now = new Date();
    const ids = [...new Set(sessions.map((session) => session.userId))];
    const labels = new Map<string, { email: string; displayName: string }>();
    if (ids.length > 0) {
      const result = await ctx.pool.query<{
        id: string;
        email: string;
        display_name: string;
      }>('SELECT id, email, display_name FROM users WHERE id = ANY($1::uuid[])', [ids]);
      for (const row of result.rows) {
        labels.set(row.id, { email: row.email, displayName: row.display_name });
      }
    }
    const q = filter.data.q.trim().toLowerCase();
    const items = sessions
      .map((session) => ({
        id: session.id,
        userId: session.userId,
        email: labels.get(session.userId)?.email ?? '',
        displayName: labels.get(session.userId)?.displayName ?? '',
        providerUid: session.providerUid,
        ip: session.ip,
        userAgent: session.userAgent,
        createdAt: session.createdAt.toISOString(),
        lastSeenAt: session.lastSeenAt.toISOString(),
        absoluteExpiresAt: session.absoluteExpiresAt.toISOString(),
        revokedAt: session.revokedAt === null ? null : session.revokedAt.toISOString(),
        revokeReason: session.revokeReason,
        active: isUserSessionActive(session, settings, now),
      }))
      .filter((session) => !filter.data.activeOnly || session.active)
      .filter(
        (session) =>
          q.length === 0 ||
          session.email.toLowerCase().includes(q) ||
          session.displayName.toLowerCase().includes(q) ||
          session.providerUid.toLowerCase().includes(q),
      );

    return renderAdminPage(ctx, request, reply, 'admin/sessions.ejs', {
      title: '会话管理',
      items,
      q: filter.data.q,
      activeOnly: filter.data.activeOnly,
    });
  });

  app.post('/admin/sessions/:uid/revoke', async (request, reply) => {
    const uid = pathToken(request, 'uid');
    const parsed = z.string().min(1).max(300).safeParse(uid);
    if (!parsed.success) {
      return renderAdminError(ctx, request, reply, 400, LIST_ERROR);
    }
    await revokeSessionByUid(
      ctx.pool,
      parsed.data,
      REVOKE_REASON,
      adminActor(request.adminSession!, request),
    );
    return redirectToList(reply);
  });

  app.post('/admin/users/:id/sessions/revoke', async (request, reply) => {
    const id = pathToken(request, 'id');
    const parsed = z.string().uuid().safeParse(id);
    if (!parsed.success) {
      return renderAdminError(ctx, request, reply, 400, LIST_ERROR);
    }
    await revokeUserSessions(
      ctx.pool,
      parsed.data,
      REVOKE_REASON,
      adminActor(request.adminSession!, request),
    );
    return redirectToList(reply);
  });
}
