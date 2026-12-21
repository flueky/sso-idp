import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { writeAudit } from '../audit/service.js';
import type { OidcRuntime } from '../oidc/provider.js';
import {
  DEFAULT_SETTINGS,
  getSettings,
  updateSettings,
  type SecuritySettings,
} from '../settings/service.js';
import {
  adminActor,
  bodyFields,
  createAdminContext,
  preparePage,
  renderAdminError,
  renderAdminPage,
  stringField,
  type AdminRouteDeps,
} from './views.js';

export interface AdminSettingsRouteDeps extends AdminRouteDeps {
  runtime: OidcRuntime;
}

const VALIDATION_ERROR = '设置值不合法，请检查后重试。';
const positiveInt = z.coerce.number().int().positive();

const settingsFormSchema = z.object({
  passwordMinLength: positiveInt.optional(),
  passwordMaxLength: positiveInt.optional(),
  maxFailedAttempts: positiveInt.optional(),
  lockoutMinutes: positiveInt.optional(),
  ipFailureWindowMinutes: positiveInt.optional(),
  ipFailureLimit: positiveInt.optional(),
  sessionIdleSeconds: positiveInt.optional(),
  sessionAbsoluteSeconds: positiveInt.optional(),
  adminSessionIdleSeconds: positiveInt.optional(),
  adminSessionAbsoluteSeconds: positiveInt.optional(),
  portalSessionIdleSeconds: positiveInt.optional(),
  portalSessionAbsoluteSeconds: positiveInt.optional(),
  authorizationCodeTtlSeconds: positiveInt.optional(),
  accessTokenTtlSeconds: positiveInt.optional(),
  idTokenTtlSeconds: positiveInt.optional(),
  interactionTtlSeconds: positiveInt.optional(),
  signingKeyRetentionSeconds: positiveInt.optional(),
});

/** Admin console page for the platform security settings persisted in system_settings. */
export function registerAdminSettingsRoutes(app: FastifyInstance, deps: AdminSettingsRouteDeps): void {
  const ctx = createAdminContext(deps);
  const { runtime } = deps;

  app.get('/admin/settings', async (request, reply) => {
    const settings = await getSettings(ctx.pool);
    return renderAdminPage(ctx, request, reply, 'admin/settings.ejs', {
      title: '安全设置',
      settings: {
        ...settings,
        passwordMinLength: String(settings.passwordMinLength),
        passwordMaxLength: String(settings.passwordMaxLength),
        maxFailedAttempts: String(settings.maxFailedAttempts),
        lockoutMinutes: String(settings.lockoutMinutes),
        ipFailureWindowMinutes: String(settings.ipFailureWindowMinutes),
        ipFailureLimit: String(settings.ipFailureLimit),
        sessionIdleSeconds: String(settings.sessionIdleSeconds),
        sessionAbsoluteSeconds: String(settings.sessionAbsoluteSeconds),
        adminSessionIdleSeconds: String(settings.adminSessionIdleSeconds),
        adminSessionAbsoluteSeconds: String(settings.adminSessionAbsoluteSeconds),
        portalSessionIdleSeconds: String(settings.portalSessionIdleSeconds),
        portalSessionAbsoluteSeconds: String(settings.portalSessionAbsoluteSeconds),
        authorizationCodeTtlSeconds: String(settings.authorizationCodeTtlSeconds),
        accessTokenTtlSeconds: String(settings.accessTokenTtlSeconds),
        idTokenTtlSeconds: String(settings.idTokenTtlSeconds),
        interactionTtlSeconds: String(settings.interactionTtlSeconds),
        signingKeyRetentionSeconds: String(settings.signingKeyRetentionSeconds),
      },
      defaults: DEFAULT_SETTINGS,
    });
  });

  app.post('/admin/settings', async (request, reply) => {
    const raw = bodyFields(request);
    const input: Record<string, string> = {};
    for (const key of Object.keys(DEFAULT_SETTINGS)) {
      const value = stringField(raw, key);
      if (value !== '') input[key] = value;
    }
    const parsed = settingsFormSchema.safeParse(input);
    if (!parsed.success) {
      return renderAdminError(ctx, request, reply, 400, VALIDATION_ERROR);
    }
    const patch = Object.fromEntries(
      Object.entries(parsed.data).filter(([, value]) => value !== undefined),
    ) as Partial<SecuritySettings>;
    const before = await getSettings(ctx.pool);

    let after: SecuritySettings;
    try {
      after = await updateSettings(ctx.pool, patch);
    } catch {
      return renderAdminError(ctx, request, reply, 400, VALIDATION_ERROR);
    }
    await runtime.reloadSettings();

    const settingKeys = Object.keys(patch).filter(
      (key) => before[key as keyof SecuritySettings] !== after[key as keyof SecuritySettings],
    );
    if (settingKeys.length > 0) {
      await writeAudit(ctx.pool, {
        eventType: 'settings.updated',
        result: 'success',
        actor: adminActor(request.adminSession!, request),
        targetType: 'settings',
        targetId: '1',
        metadata: {
          settingKeys,
          changes: settingKeys.map((key) => ({
            field: key,
            oldValue: before[key as keyof SecuritySettings],
            newValue: after[key as keyof SecuritySettings],
          })),
        },
      });
    }

    preparePage(reply);
    return reply.code(303).header('location', '/admin/settings').send();
  });
}
