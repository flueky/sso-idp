import { z } from 'zod';

export type NodeEnv = 'production' | 'development' | 'test';
export type LogLevel = 'fatal' | 'error' | 'warn' | 'info' | 'debug' | 'trace' | 'silent';

export interface AppConfig {
  nodeEnv: NodeEnv;
  host: string;
  port: number;
  issuer: string;
  allowInsecureHttp: boolean;
  trustedProxies: string[];
  databaseUrl: string;
  appMasterKey: Buffer;
  logLevel: LogLevel;
  backupDir: string;
}

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

/** Scheme comparison via URL so uppercase schemes such as HTTPS:// are handled correctly. */
export function isSecureIssuer(issuer: string): boolean {
  return new URL(issuer).protocol === 'https:';
}

const NODE_ENVS = ['production', 'development', 'test'] as const;
const LOG_LEVELS = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'] as const;

const envSchema = z
  .object({
    NODE_ENV: z.enum(NODE_ENVS).default('production'),
    HOST: z.string().min(1).default('0.0.0.0'),
    PORT: z.coerce.number().int().min(1).max(65535).default(8080),
    ISSUER: z.string().min(1),
    ALLOW_INSECURE_HTTP: z.enum(['true', 'false']).default('false').transform((v) => v === 'true'),
    TRUSTED_PROXIES: z.string().default(''),
    DATABASE_URL: z.string().min(1),
    APP_MASTER_KEY: z.string().min(1),
    LOG_LEVEL: z.enum(LOG_LEVELS).default('info'),
    BACKUP_DIR: z.string().min(1).default('./backups'),
  })
  .superRefine((data, ctx) => {
    if (typeof data.ISSUER === 'string' && data.ISSUER.length > 0) {
      const issuerIssue = validateIssuer(data.ISSUER, data.ALLOW_INSECURE_HTTP);
      if (issuerIssue) {
        ctx.addIssue({ code: 'custom', path: ['ISSUER'], message: issuerIssue });
      }
    }
    if (
      typeof data.APP_MASTER_KEY === 'string' &&
      data.APP_MASTER_KEY.length > 0 &&
      decodeMasterKey(data.APP_MASTER_KEY) === undefined
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['APP_MASTER_KEY'],
        message: 'must be a base64url string that decodes to exactly 32 bytes',
      });
    }
    if (
      typeof data.DATABASE_URL === 'string' &&
      data.DATABASE_URL.length > 0 &&
      !isValidDatabaseUrl(data.DATABASE_URL)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['DATABASE_URL'],
        message: 'must be a valid postgres:// or postgresql:// connection string',
      });
    }
  });

function readEnv(env: NodeJS.ProcessEnv, key: string): string | undefined {
  const value = env[key];
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length === 0 ? undefined : trimmed;
}

function validateIssuer(value: string, allowInsecureHttp: boolean): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return 'must be a valid absolute URL';
  }
  if (url.protocol === 'http:') {
    if (!allowInsecureHttp) {
      return 'must use https:// (http:// is allowed only when ALLOW_INSECURE_HTTP=true)';
    }
  } else if (url.protocol !== 'https:') {
    return 'must use https:// (http:// is allowed only when ALLOW_INSECURE_HTTP=true)';
  }
  if (url.username !== '' || url.password !== '') {
    return 'must not contain credentials';
  }
  if (url.search !== '' || url.hash !== '') {
    return 'must not contain a query or fragment';
  }
  return undefined;
}

function decodeMasterKey(value: string): Buffer | undefined {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return undefined;
  const key = Buffer.from(value, 'base64url');
  if (key.length !== 32) return undefined;
  if (key.toString('base64url') !== value) return undefined;
  return key;
}

function isValidDatabaseUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === 'postgres:' || url.protocol === 'postgresql:';
  } catch {
    return false;
  }
}

function formatIssues(error: z.ZodError): string {
  const seen = new Set<string>();
  const parts: string[] = [];
  for (const issue of error.issues) {
    const variable = issue.path.length > 0 ? String(issue.path[0]) : 'ENV';
    const text = `${variable}: ${issue.message}`;
    if (!seen.has(text)) {
      seen.add(text);
      parts.push(text);
    }
  }
  return `Invalid configuration: ${parts.join('; ')}`;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const input = {
    NODE_ENV: readEnv(env, 'NODE_ENV')?.toLowerCase(),
    HOST: readEnv(env, 'HOST'),
    PORT: readEnv(env, 'PORT'),
    ISSUER: readEnv(env, 'ISSUER'),
    ALLOW_INSECURE_HTTP: readEnv(env, 'ALLOW_INSECURE_HTTP')?.toLowerCase(),
    TRUSTED_PROXIES: readEnv(env, 'TRUSTED_PROXIES'),
    DATABASE_URL: readEnv(env, 'DATABASE_URL'),
    APP_MASTER_KEY: readEnv(env, 'APP_MASTER_KEY'),
    LOG_LEVEL: readEnv(env, 'LOG_LEVEL')?.toLowerCase(),
    BACKUP_DIR: readEnv(env, 'BACKUP_DIR'),
  };

  const parsed = envSchema.safeParse(input);
  if (!parsed.success) {
    throw new ConfigError(formatIssues(parsed.error));
  }

  const data = parsed.data;
  const appMasterKey = decodeMasterKey(data.APP_MASTER_KEY);
  if (appMasterKey === undefined) {
    throw new ConfigError(
      'Invalid configuration: APP_MASTER_KEY: must be a base64url string that decodes to exactly 32 bytes',
    );
  }

  return {
    nodeEnv: data.NODE_ENV,
    host: data.HOST,
    port: data.PORT,
    issuer: data.ISSUER.replace(/\/+$/, ''),
    allowInsecureHttp: data.ALLOW_INSECURE_HTTP,
    trustedProxies: data.TRUSTED_PROXIES.split(',')
      .map((proxy) => proxy.trim())
      .filter((proxy) => proxy.length > 0),
    databaseUrl: data.DATABASE_URL,
    appMasterKey,
    logLevel: data.LOG_LEVEL,
    backupDir: data.BACKUP_DIR,
  };
}
