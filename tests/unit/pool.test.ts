import { describe, expect, it, vi } from 'vitest';
import { createPool } from '../../src/db/pool.js';

const DATABASE_URL = 'postgres://sso:super-secret-password@127.0.0.1:5432/unused';

describe('createPool', () => {
  it('attaches an error listener to the pool', async () => {
    const pool = createPool(DATABASE_URL);
    try {
      expect(pool.listenerCount('error')).toBeGreaterThanOrEqual(1);
    } finally {
      await pool.end();
    }
  });

  it('does not throw an uncaught error when an idle client error is emitted', async () => {
    const onError = vi.fn();
    const pool = createPool(DATABASE_URL, { onError });
    try {
      const error = new Error('terminating connection due to administrator command');
      expect(() => pool.emit('error', error)).not.toThrow();
      expect(onError).toHaveBeenCalledTimes(1);
      expect(onError).toHaveBeenCalledWith(error);
    } finally {
      await pool.end();
    }
  });

  it('logs to stderr by default without leaking the database password', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const pool = createPool(DATABASE_URL);
    try {
      const error = new Error('Connection terminated unexpectedly');
      expect(() => pool.emit('error', error)).not.toThrow();
      expect(errorSpy).toHaveBeenCalledTimes(1);
      const logged = errorSpy.mock.calls[0]?.join(' ') ?? '';
      expect(logged).toContain('Connection terminated unexpectedly');
      expect(logged).not.toContain('super-secret-password');
    } finally {
      await pool.end();
      errorSpy.mockRestore();
    }
  });

  it('falls back to stderr when the custom error handler throws', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const pool = createPool(DATABASE_URL, {
      onError: () => {
        throw new Error('logger broken');
      },
    });
    try {
      const error = new Error('idle client failed');
      expect(() => pool.emit('error', error)).not.toThrow();
      expect(errorSpy).toHaveBeenCalledTimes(1);
      expect(errorSpy.mock.calls[0]?.join(' ')).toContain('idle client failed');
    } finally {
      await pool.end();
      errorSpy.mockRestore();
    }
  });
});
