export const validEnv = (overrides: Record<string, string | undefined> = {}) =>
  ({
    NODE_ENV: 'test',
    HOST: '127.0.0.1',
    PORT: '8080',
    ISSUER: 'https://idp.test',
    DATABASE_URL: 'postgres://u:p@localhost:5432/sso',
    APP_MASTER_KEY: Buffer.alloc(32, 7).toString('base64url'),
    LOG_LEVEL: 'silent',
    ...overrides,
  }) as NodeJS.ProcessEnv;
