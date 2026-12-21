import { createHash } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { writeAudit } from '../audit/service.js';
import { createNextSigningKey, listSigningKeys } from '../keys/service.js';
import {
  adminActor,
  bodyFields,
  createAdminContext,
  preparePage,
  queryFlag,
  renderAdminError,
  renderAdminPage,
  stringField,
  type AdminRouteDeps,
} from './views.js';

export interface AdminKeyRouteDeps extends AdminRouteDeps {
  encryptionKey: Buffer;
}

const CONFIRM_ERROR = '请输入 ROTATE 以确认生成新密钥。';
const confirmSchema = z.literal('ROTATE');

function keyFingerprint(publicJwk: { n?: unknown }): string {
  return typeof publicJwk.n === 'string'
    ? createHash('sha256').update(publicJwk.n, 'utf8').digest('hex').slice(0, 16)
    : '';
}

/** Admin console signing key inventory and creation of a pending `next` key. */
export function registerAdminKeyRoutes(app: FastifyInstance, deps: AdminKeyRouteDeps): void {
  const ctx = createAdminContext(deps);
  const { encryptionKey } = deps;

  app.get('/admin/keys', async (request, reply) => {
    const keys = await listSigningKeys(ctx.pool);
    return renderAdminPage(ctx, request, reply, 'admin/keys.ejs', {
      title: '签名密钥',
      notice: queryFlag(request, 'rotated')
        ? '新密钥已生成，重启服务后生效；当前签发仍使用 active 密钥。'
        : null,
      keys: keys.map((key) => ({
        id: key.id,
        kid: key.kid,
        alg: key.alg,
        status: key.status,
        createdAt: key.createdAt.toISOString(),
        activatedAt: key.activatedAt === null ? null : key.activatedAt.toISOString(),
        retiredAt: key.retiredAt === null ? null : key.retiredAt.toISOString(),
        notAfter: key.notAfter === null ? null : key.notAfter.toISOString(),
      })),
    });
  });

  app.get('/admin/keys/rotate', async (request, reply) => {
    return renderAdminPage(ctx, request, reply, 'admin/confirm.ejs', {
      title: '生成新签名密钥',
      message: '将生成一把 next 密钥；重启服务后它才会成为 active 并用于签发令牌。',
      formAction: '/admin/keys/rotate',
      backHref: '/admin/keys',
      confirmValue: 'ROTATE',
      confirmLabel: '确认生成',
    });
  });

  app.post('/admin/keys/rotate', async (request, reply) => {
    if (!confirmSchema.safeParse(stringField(bodyFields(request), 'confirm')).success) {
      return renderAdminError(ctx, request, reply, 400, CONFIRM_ERROR);
    }
    const created = await createNextSigningKey(ctx.pool, encryptionKey);
    await writeAudit(ctx.pool, {
      eventType: 'signing_key.created',
      result: 'success',
      actor: adminActor(request.adminSession!, request),
      targetType: 'signing_key',
      targetId: created.id,
      metadata: {
        kid: created.kid,
        alg: created.alg,
        status: created.status,
        fingerprint: keyFingerprint(created.publicJwk),
      },
    });
    preparePage(reply);
    return reply.code(303).header('location', '/admin/keys?rotated=1').send();
  });
}
