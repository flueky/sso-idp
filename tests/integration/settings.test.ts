import type { Pool } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_SETTINGS,
  getSettings,
  updateSettings,
} from '../../src/modules/settings/service.js';
import { createTestPool, resetTestDatabase } from '../helpers/db.js';

describe('security settings service', () => {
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

  it('returns defaults when no settings row exists', async () => {
    await expect(getSettings(pool)).resolves.toEqual(DEFAULT_SETTINGS);
  });

  it('updates one field and preserves the rest', async () => {
    const updated = await updateSettings(pool, { passwordMinLength: 14 });
    expect(updated.passwordMinLength).toBe(14);
    expect(updated).toEqual({ ...DEFAULT_SETTINGS, passwordMinLength: 14 });
    await expect(getSettings(pool)).resolves.toEqual(updated);
  });

  it('persists successive updates on top of existing values', async () => {
    await updateSettings(pool, { passwordMinLength: 14 });
    const updated = await updateSettings(pool, { sessionIdleSeconds: 900 });
    expect(updated.passwordMinLength).toBe(14);
    expect(updated.sessionIdleSeconds).toBe(900);
    expect(updated.passwordMaxLength).toBe(DEFAULT_SETTINGS.passwordMaxLength);
  });

  it('rejects zero and negative values', async () => {
    await expect(updateSettings(pool, { passwordMinLength: 0 })).rejects.toThrow();
    await expect(updateSettings(pool, { passwordMaxLength: -5 })).rejects.toThrow();
    await expect(updateSettings(pool, { sessionIdleSeconds: 0 })).rejects.toThrow();
    await expect(getSettings(pool)).resolves.toEqual(DEFAULT_SETTINGS);
  });

  it('rejects non-integer values', async () => {
    await expect(updateSettings(pool, { passwordMinLength: 12.5 })).rejects.toThrow();
    await expect(updateSettings(pool, { lockoutMinutes: 1.2 })).rejects.toThrow();
    await expect(updateSettings(pool, { ipFailureLimit: Number.NaN })).rejects.toThrow();
    await expect(getSettings(pool)).resolves.toEqual(DEFAULT_SETTINGS);
  });

  it('rejects passwordMinLength greater than passwordMaxLength', async () => {
    await expect(
      updateSettings(pool, { passwordMinLength: 20, passwordMaxLength: 10 }),
    ).rejects.toThrow();
    await expect(updateSettings(pool, { passwordMinLength: 200 })).rejects.toThrow();
    await expect(updateSettings(pool, { passwordMaxLength: 8 })).rejects.toThrow();
    await expect(getSettings(pool)).resolves.toEqual(DEFAULT_SETTINGS);
  });
});
