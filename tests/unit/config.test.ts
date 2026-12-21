import { describe, expect, it } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { validEnv } from '../helpers/env.js';

describe('loadConfig', () => {
  it('loads a valid configuration', () => {
    const config = loadConfig(validEnv());
    expect(config.issuer).toBe('https://idp.test');
    expect(config.nodeEnv).toBe('test');
    expect(config.host).toBe('127.0.0.1');
    expect(config.port).toBe(8080);
    expect(config.allowInsecureHttp).toBe(false);
    expect(config.trustedProxies).toEqual([]);
    expect(config.databaseUrl).toBe('postgres://u:p@localhost:5432/sso');
    expect(config.appMasterKey).toHaveLength(32);
    expect(config.logLevel).toBe('silent');
  });

  it('strips trailing slashes from the issuer', () => {
    expect(loadConfig(validEnv({ ISSUER: 'https://idp.test/' })).issuer).toBe('https://idp.test');
    expect(loadConfig(validEnv({ ISSUER: 'https://idp.test///' })).issuer).toBe('https://idp.test');
  });

  it('allows http issuer only when ALLOW_INSECURE_HTTP is true', () => {
    const config = loadConfig(
      validEnv({ ISSUER: 'http://192.168.1.10:8080', ALLOW_INSECURE_HTTP: 'true' }),
    );
    expect(config.issuer).toBe('http://192.168.1.10:8080');
    expect(config.allowInsecureHttp).toBe(true);
  });

  it('rejects http issuer by default', () => {
    expect(() => loadConfig(validEnv({ ISSUER: 'http://192.168.1.10:8080' }))).toThrow(/https/i);
  });

  it('rejects a missing issuer and names the variable', () => {
    expect(() => loadConfig(validEnv({ ISSUER: undefined }))).toThrow(/ISSUER/i);
  });

  it('rejects a malformed issuer without leaking its value', () => {
    expect(() => loadConfig(validEnv({ ISSUER: 'not a url secret-value' }))).toThrow(/ISSUER/i);
  });

  it('rejects a short APP_MASTER_KEY', () => {
    expect(() => loadConfig(validEnv({ APP_MASTER_KEY: 'short' }))).toThrow(/APP_MASTER_KEY/i);
  });

  it('rejects a missing DATABASE_URL', () => {
    expect(() => loadConfig(validEnv({ DATABASE_URL: undefined }))).toThrow(/DATABASE_URL/i);
  });

  it('parses TRUSTED_PROXIES as a comma-separated list', () => {
    expect(
      loadConfig(validEnv({ TRUSTED_PROXIES: '10.0.0.0/8, 192.168.1.1' })).trustedProxies,
    ).toEqual(['10.0.0.0/8', '192.168.1.1']);
  });

  it('ignores empty TRUSTED_PROXIES entries and defaults', () => {
    expect(loadConfig(validEnv({ TRUSTED_PROXIES: ' , ' })).trustedProxies).toEqual([]);
    const config = loadConfig(
      validEnv({ LOG_LEVEL: undefined, HOST: undefined, PORT: undefined, BACKUP_DIR: undefined }),
    );
    expect(config.logLevel).toBe('info');
    expect(config.host).toBe('0.0.0.0');
    expect(config.port).toBe(8080);
    expect(config.backupDir).toBe('./backups');
  });
});
