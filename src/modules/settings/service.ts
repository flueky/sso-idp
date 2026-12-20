import type { Pool } from 'pg';
import { z } from 'zod';
import { withTransaction, type Db } from '../../db/pool.js';

export interface SecuritySettings {
  passwordMinLength: number;
  passwordMaxLength: number;
  maxFailedAttempts: number;
  lockoutMinutes: number;
  ipFailureWindowMinutes: number;
  ipFailureLimit: number;
  sessionIdleSeconds: number;
  sessionAbsoluteSeconds: number;
  adminSessionIdleSeconds: number;
  adminSessionAbsoluteSeconds: number;
  portalSessionIdleSeconds: number;
  portalSessionAbsoluteSeconds: number;
  authorizationCodeTtlSeconds: number;
  accessTokenTtlSeconds: number;
  idTokenTtlSeconds: number;
  interactionTtlSeconds: number;
  signingKeyRetentionSeconds: number;
}

export const DEFAULT_SETTINGS: SecuritySettings = Object.freeze({
  passwordMinLength: 12,
  passwordMaxLength: 128,
  maxFailedAttempts: 5,
  lockoutMinutes: 15,
  ipFailureWindowMinutes: 15,
  ipFailureLimit: 20,
  sessionIdleSeconds: 1800,
  sessionAbsoluteSeconds: 28800,
  adminSessionIdleSeconds: 1800,
  adminSessionAbsoluteSeconds: 28800,
  portalSessionIdleSeconds: 1800,
  portalSessionAbsoluteSeconds: 28800,
  authorizationCodeTtlSeconds: 300,
  accessTokenTtlSeconds: 3600,
  idTokenTtlSeconds: 3600,
  interactionTtlSeconds: 600,
  signingKeyRetentionSeconds: 86400,
});

export class SettingsValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SettingsValidationError';
  }
}

const positiveInt = z.number().int().positive();

const settingsSchema = z
  .object({
    passwordMinLength: positiveInt,
    passwordMaxLength: positiveInt,
    maxFailedAttempts: positiveInt,
    lockoutMinutes: positiveInt,
    ipFailureWindowMinutes: positiveInt,
    ipFailureLimit: positiveInt,
    sessionIdleSeconds: positiveInt,
    sessionAbsoluteSeconds: positiveInt,
    adminSessionIdleSeconds: positiveInt,
    adminSessionAbsoluteSeconds: positiveInt,
    portalSessionIdleSeconds: positiveInt,
    portalSessionAbsoluteSeconds: positiveInt,
    authorizationCodeTtlSeconds: positiveInt,
    accessTokenTtlSeconds: positiveInt,
    idTokenTtlSeconds: positiveInt,
    interactionTtlSeconds: positiveInt,
    signingKeyRetentionSeconds: positiveInt,
  })
  .strict();

const settingsPatchSchema = settingsSchema.partial();

function formatIssues(error: z.ZodError): string {
  return error.issues
    .map((issue) => {
      const path = issue.path.length > 0 ? issue.path.join('.') : 'settings';
      return `${path}: ${issue.message}`;
    })
    .join('; ');
}

function parseSettings(value: unknown): SecuritySettings {
  const merged = { ...DEFAULT_SETTINGS, ...(value as Record<string, unknown>) };
  const parsed = settingsSchema.safeParse(merged);
  if (!parsed.success) {
    throw new SettingsValidationError(`Invalid settings: ${formatIssues(parsed.error)}`);
  }
  return validateRelations(parsed.data);
}

function parseStoredSettings(value: unknown): SecuritySettings {
  if (value === null || value === undefined || typeof value !== 'object') {
    return { ...DEFAULT_SETTINGS };
  }
  return parseSettings(value);
}

function validateRelations(settings: SecuritySettings): SecuritySettings {
  if (settings.passwordMinLength > settings.passwordMaxLength) {
    throw new SettingsValidationError(
      'passwordMinLength: must be less than or equal to passwordMaxLength',
    );
  }
  return settings;
}

export async function getSettings(db: Db): Promise<SecuritySettings> {
  const result = await db.query<{ value: unknown }>('SELECT value FROM system_settings WHERE id = 1');
  const row = result.rows[0];
  if (!row) {
    return { ...DEFAULT_SETTINGS };
  }
  return parseStoredSettings(row.value);
}

export async function updateSettings(
  pool: Pool,
  patch: Partial<SecuritySettings>,
): Promise<SecuritySettings> {
  const definedPatch = Object.fromEntries(
    Object.entries(patch).filter(([, value]) => value !== undefined),
  );
  const parsedPatch = settingsPatchSchema.safeParse(definedPatch);
  if (!parsedPatch.success) {
    throw new SettingsValidationError(formatIssues(parsedPatch.error));
  }

  return withTransaction(pool, async (client) => {
    const existing = await client.query<{ value: unknown }>(
      'SELECT value FROM system_settings WHERE id = 1 FOR UPDATE',
    );
    const current = existing.rows[0]
      ? parseStoredSettings(existing.rows[0].value)
      : { ...DEFAULT_SETTINGS };
    const merged = parseSettings({ ...current, ...parsedPatch.data });

    const saved = await client.query<{ value: unknown }>(
      `INSERT INTO system_settings (id, value, updated_at)
       VALUES (1, $1::jsonb, now())
       ON CONFLICT (id) DO UPDATE
       SET value = EXCLUDED.value, updated_at = now()
       RETURNING value`,
      [JSON.stringify(merged)],
    );
    const row = saved.rows[0];
    if (!row) {
      throw new Error('failed to persist settings');
    }
    return parseStoredSettings(row.value);
  });
}
