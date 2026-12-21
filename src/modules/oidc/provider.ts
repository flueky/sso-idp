import Provider, {
  errors,
  interactionPolicy,
  type Adapter,
  type AdapterFactory,
  type AdapterPayload,
  type Client,
  type Configuration,
  type KoaContextWithOIDC,
  type ResourceServer,
} from 'oidc-provider';
import type { Pool } from 'pg';
import { isSecureIssuer, type AppConfig } from '../../config.js';
import { canUserAccessClient } from '../access/service.js';
import { getUserById } from '../accounts/users.js';
import { getClientByOauthClientId, loadProviderClient } from '../clients/service.js';
import { getProviderJwks } from '../keys/service.js';
import {
  getUserSessionByProviderUid,
  isUserSessionActive,
  recordProviderSessionSaved,
  touchUserSession,
} from '../sessions/user-sessions.js';
import { getSettings, type SecuritySettings } from '../settings/service.js';
import { createPostgresAdapter } from './adapter.js';
import { buildUserClaims, userinfoResource } from './claims.js';

export { userinfoResource };

/** Minimal pino-compatible surface; supplied by the app so OIDC events share log redaction. */
export interface OidcLogger {
  warn(obj: Record<string, unknown>, msg: string): void;
}

export interface OidcRuntime {
  provider: Provider;
  userinfoResource: string;
  invalidateClient(oauthClientId: string): void;
  reloadSettings(): Promise<void>;
  setLogger(logger: OidcLogger): void;
}

export interface CreateOidcRuntimeDeps {
  config: AppConfig;
  pool: Pool;
  encryptionKey: Buffer;
  cookieSigningKey: Buffer;
}

interface CachedClientTtl {
  accessTokenTtlSeconds: number | null;
  idTokenTtlSeconds: number | null;
}

const ALLOWED_SCOPES = ['openid', 'profile', 'email'];

const pendingOperations = new WeakMap<Provider, Set<Promise<unknown>>>();

function trackPending(provider: Provider, operation: Promise<unknown>): void {
  let pending = pendingOperations.get(provider);
  if (!pending) {
    pending = new Set<Promise<unknown>>();
    pendingOperations.set(provider, pending);
  }
  const tracked: Promise<unknown> = operation.finally(() => {
    pending?.delete(tracked);
  });
  pending.add(tracked);
}

/**
 * Waits for background provider event writes (session ledger, authorization activity) started
 * by this runtime. Used on app close and by tests before resetting shared state.
 */
export async function waitForOidcPending(runtime: OidcRuntime): Promise<void> {
  const pending = pendingOperations.get(runtime.provider);
  if (!pending) {
    return;
  }
  while (pending.size > 0) {
    await Promise.allSettled([...pending]);
  }
}

function logOidcFailure(
  logger: OidcLogger | undefined,
  config: AppConfig,
  event: string,
  ctx: KoaContextWithOIDC | undefined,
  error: unknown,
): void {
  if (config.logLevel === 'silent' || logger === undefined) {
    return;
  }
  const record: Record<string, unknown> = { event };
  if (ctx !== undefined) {
    const route = ctx.oidc?.route;
    if (typeof route === 'string') {
      record.route = route;
    }
  }
  if (error instanceof errors.OIDCProviderError) {
    record.error = error.error;
    record.status = error.status;
  }
  if (error instanceof Error) {
    record.name = error.name;
  }
  // Only fixed, non-sensitive fields are logged, and always through the app's pino logger so
  // redaction, log level and structured output stay consistent with request logs.
  logger.warn(record, 'oidc operation failed');
}

function readRawScopeTokens(ctx: KoaContextWithOIDC): string[] {
  const values: unknown[] = [];
  const query = (ctx as unknown as { query?: Record<string, unknown> }).query;
  if (query?.scope !== undefined) {
    values.push(query.scope);
  }
  const body = ctx.oidc.body;
  if (body?.scope !== undefined) {
    values.push(body.scope);
  }
  const tokens: string[] = [];
  for (const value of values) {
    if (typeof value === 'string') {
      tokens.push(...value.split(/\s+/).filter((item) => item.length > 0));
    } else if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === 'string') {
          tokens.push(...item.split(/\s+/).filter((entry) => entry.length > 0));
        }
      }
    }
  }
  return tokens;
}

function toAdapterPayload(metadata: AdapterPayload): AdapterPayload {
  return metadata;
}

function wrapClientAdapter(
  base: Adapter,
  pool: Pool,
  encryptionKey: Buffer,
  ttlCache: Map<string, CachedClientTtl>,
): Adapter {
  return {
    async find(id: string): Promise<AdapterPayload | undefined> {
      const loaded = await loadProviderClient(pool, encryptionKey, id);
      if (!loaded) {
        ttlCache.delete(id);
        return undefined;
      }
      ttlCache.set(id, {
        accessTokenTtlSeconds: loaded.accessTokenTtlSeconds,
        idTokenTtlSeconds: loaded.idTokenTtlSeconds,
      });
      return toAdapterPayload(loaded.metadata);
    },
    upsert: (id, payload, expiresIn) => base.upsert(id, payload, expiresIn),
    findByUserCode: (userCode) => base.findByUserCode(userCode),
    findByUid: (uid) => base.findByUid(uid),
    consume: (id) => base.consume(id),
    destroy: (id) => base.destroy(id),
    revokeByGrantId: (grantId) => base.revokeByGrantId(grantId),
  };
}

function hasSuccessfulLoginResult(ctx: KoaContextWithOIDC): boolean {
  const result = ctx.oidc.result as { login?: unknown } | undefined;
  return (
    result !== undefined &&
    result !== null &&
    typeof result === 'object' &&
    result.login !== undefined &&
    result.login !== null &&
    typeof result.login === 'object'
  );
}

function addPlatformLoginChecks(
  policy: ReturnType<typeof interactionPolicy.base>,
  isLedgerSessionActive: (ctx: KoaContextWithOIDC) => Promise<boolean>,
  isAccessAllowed: (ctx: KoaContextWithOIDC) => Promise<boolean>,
): void {
  const loginPrompt = policy.get('login');
  if (!loginPrompt) {
    throw new Error('oidc-provider login interaction prompt is missing');
  }

  loginPrompt.checks.add(
    new interactionPolicy.Check(
      'platform_account_unavailable',
      'End-User account is no longer active',
      'login_required',
      async (ctx) => {
        const session = ctx.oidc.session;
        if (!session?.accountId) {
          return false;
        }
        const account = ctx.oidc.account;
        return !account || account.accountId !== session.accountId;
      },
    ),
  );

  loginPrompt.checks.add(
    new interactionPolicy.Check(
      'platform_session_inactive',
      'Platform SSO session requires re-authentication',
      'login_required',
      async (ctx) => {
        const session = ctx.oidc.session;
        if (!session?.accountId) {
          return false;
        }
        if (hasSuccessfulLoginResult(ctx)) {
          return false;
        }
        return !(await isLedgerSessionActive(ctx));
      },
    ),
  );

  loginPrompt.checks.add(
    new interactionPolicy.Check(
      'platform_access_revoked',
      'End-User is not assigned to the requested application',
      'login_required',
      async (ctx) => {
        const session = ctx.oidc.session;
        if (!session?.accountId) {
          return false;
        }
        return !(await isAccessAllowed(ctx));
      },
    ),
  );
}

export async function createOidcRuntime(
  deps: CreateOidcRuntimeDeps,
): Promise<OidcRuntime> {
  const { config, pool, encryptionKey, cookieSigningKey } = deps;
  const issuer = config.issuer;
  const resource = userinfoResource(issuer);
  const secureCookies = isSecureIssuer(issuer);

  let oidcLogger: OidcLogger | undefined;
  let currentSettings: SecuritySettings = await getSettings(pool);
  const ttlCache = new Map<string, CachedClientTtl>();
  const jwks = await getProviderJwks(pool, encryptionKey);

  const baseAdapterFactory = createPostgresAdapter(pool);
  const adapterFactory: AdapterFactory = (model) => {
    const base = baseAdapterFactory(model);
    if (model === 'Client') {
      return wrapClientAdapter(base, pool, encryptionKey, ttlCache);
    }
    return base;
  };

  const policy = interactionPolicy.base();
  policy.remove('consent');

  const isLedgerSessionActive = async (ctx: KoaContextWithOIDC): Promise<boolean> => {
    const session = ctx.oidc.session;
    if (!session?.accountId) {
      return false;
    }
    const ledger = await getUserSessionByProviderUid(pool, session.uid);
    if (!ledger) {
      return false;
    }
    if (ledger.userId.toLowerCase() !== session.accountId.toLowerCase()) {
      return false;
    }
    const settings = await getSettings(pool);
    return isUserSessionActive(ledger, settings);
  };

  const isAccessAllowed = async (ctx: KoaContextWithOIDC): Promise<boolean> => {
    const session = ctx.oidc.session;
    const client = ctx.oidc.client;
    if (!session?.accountId || !client) {
      return false;
    }
    const clientRecord = await getClientByOauthClientId(pool, client.clientId);
    if (!clientRecord) {
      return false;
    }
    return canUserAccessClient(pool, session.accountId, clientRecord.id);
  };

  addPlatformLoginChecks(policy, isLedgerSessionActive, isAccessAllowed);

  const setup: Configuration = {
    adapter: adapterFactory,
    responseTypes: ['code'],
    scopes: ALLOWED_SCOPES,
    subjectTypes: ['public'],
    clientAuthMethods: ['client_secret_basic', 'client_secret_post', 'none'],
    clientDefaults: {
      grant_types: ['authorization_code'],
      response_types: ['code'],
      id_token_signed_response_alg: 'RS256',
      require_auth_time: true,
    },
    conformIdTokenClaims: false,
    claims: {
      openid: ['sub'],
      profile: ['name'],
      email: ['email', 'email_verified'],
    },
    pkce: {
      methods: ['S256'],
      required: (
        _ctx: KoaContextWithOIDC,
        client: Client,
      ): boolean => client.clientAuthMethod === 'none',
    } as unknown as Configuration['pkce'],
    interactions: {
      policy,
    },
    routes: {
      authorization: '/oauth2/authorize',
      token: '/oauth2/token',
      jwks: '/.well-known/jwks.json',
    },
    cookies: {
      keys: [cookieSigningKey],
      long: {
        httpOnly: true,
        sameSite: 'lax',
        secure: secureCookies,
      },
      short: {
        httpOnly: true,
        sameSite: 'lax',
        secure: secureCookies,
      },
    },
    discovery: {
      userinfo_endpoint: `${issuer}/userinfo`,
    },
    jwks: {
      keys: jwks.keys as unknown as Configuration['jwks'] extends
        | { keys: infer K }
        | undefined
        ? K
        : never,
    },
    findAccount: async (_ctx, sub) => {
      const user = await getUserById(pool, sub);
      if (!user || user.status !== 'active') {
        return undefined;
      }
      return {
        accountId: user.id,
        claims: (_use, scope) =>
          buildUserClaims(user, scope) as {
            sub: string;
            [key: string]: unknown;
          },
      };
    },
    loadExistingGrant: async (ctx) => {
      const client = ctx.oidc.client;
      if (!client) {
        return undefined;
      }
      const session = ctx.oidc.session;
      if (session?.accountId && !hasSuccessfulLoginResult(ctx)) {
        const account = ctx.oidc.account;
        if (!account || account.accountId !== session.accountId) {
          return undefined;
        }
        if (!(await isLedgerSessionActive(ctx))) {
          return undefined;
        }
      }
      if (session?.accountId && !(await isAccessAllowed(ctx))) {
        return undefined;
      }
      const consent = (
        ctx.oidc.result as { consent?: { grantId?: unknown } } | undefined
      )?.consent;
      const consentGrantId =
        typeof consent?.grantId === 'string' && consent.grantId.length > 0
          ? consent.grantId
          : undefined;
      const grantId =
        consentGrantId ?? ctx.oidc.session?.grantIdFor(client.clientId);
      let grant =
        grantId !== undefined
          ? await ctx.oidc.provider.Grant.find(grantId)
          : undefined;
      let changed = false;
      if (!grant) {
        const accountId = ctx.oidc.session?.accountId;
        if (!accountId) {
          return undefined;
        }
        grant = new ctx.oidc.provider.Grant({
          accountId,
          clientId: client.clientId,
        });
        changed = true;
      }

      const existingOidcScopes = new Set(
        grant.getOIDCScope().split(' ').filter((scope) => scope.length > 0),
      );
      const requestedOidcScopes = [...ctx.oidc.requestParamOIDCScopes].filter(
        (scope) => ALLOWED_SCOPES.includes(scope) && !existingOidcScopes.has(scope),
      );
      if (requestedOidcScopes.length > 0) {
        grant.addOIDCScope(requestedOidcScopes.join(' '));
        changed = true;
      }

      const requestedScopes = [...ctx.oidc.requestParamScopes];
      for (const [indicator, resourceServer] of Object.entries(
        ctx.oidc.resourceServers ?? {},
      )) {
        const existingResourceScopes = new Set(
          grant
            .getResourceScope(indicator)
            .split(' ')
            .filter((scope) => scope.length > 0),
        );
        const toGrant = requestedScopes.filter(
          (scope) => resourceServer.scopes.has(scope) && !existingResourceScopes.has(scope),
        );
        if (toGrant.length > 0) {
          grant.addResourceScope(indicator, toGrant.join(' '));
          changed = true;
        }
      }

      if (changed || !grant.jti) {
        await grant.save();
      }
      return grant;
    },
    extraTokenClaims: (_ctx, token) => {
      const sessionUid = (token as unknown as { sessionUid?: unknown }).sessionUid;
      if (typeof sessionUid === 'string' && sessionUid.length > 0) {
        return { sid: sessionUid };
      }
      return undefined;
    },
    issueRefreshToken: () => false,
    ttl: {
      AccessToken: (_ctx, token, client) => {
        const resourceTtl = (
          token as unknown as {
            resourceServer?: { accessTokenTTL?: number };
          }
        ).resourceServer?.accessTokenTTL;
        return (
          resourceTtl ??
          ttlCache.get(client.clientId)?.accessTokenTtlSeconds ??
          currentSettings.accessTokenTtlSeconds
        );
      },
      AuthorizationCode: () => currentSettings.authorizationCodeTtlSeconds,
      Grant: () => currentSettings.sessionAbsoluteSeconds,
      IdToken: (_ctx, _token, client) =>
        ttlCache.get(client.clientId)?.idTokenTtlSeconds ??
        currentSettings.idTokenTtlSeconds,
      Interaction: () => currentSettings.interactionTtlSeconds,
      Session: (_ctx, session) => {
        const exp = (session as unknown as { exp?: unknown }).exp;
        if (typeof exp === 'number' && Number.isFinite(exp)) {
          return Math.max(1, exp - Math.floor(Date.now() / 1000));
        }
        return currentSettings.sessionAbsoluteSeconds;
      },
    },
    features: {
      devInteractions: { enabled: false },
      dPoP: { enabled: false },
      backchannelLogout: { enabled: false },
      ciba: { enabled: false },
      claimsParameter: { enabled: false },
      clientCredentials: { enabled: false },
      clientIdMetadataDocument: { enabled: false },
      deviceFlow: { enabled: false },
      encryption: { enabled: false },
      fapi: { enabled: false },
      introspection: { enabled: false },
      jwtIntrospection: { enabled: false },
      jwtResponseModes: { enabled: false },
      jwtUserinfo: { enabled: false },
      mTLS: { enabled: false },
      openid4vci: { enabled: false },
      pushedAuthorizationRequests: { enabled: false },
      registration: { enabled: false },
      registrationManagement: { enabled: false },
      requestObjects: { enabled: false },
      revocation: { enabled: false },
      richAuthorizationRequests: { enabled: false },
      rpInitiatedLogout: { enabled: false },
      rpMetadataChoices: { enabled: false },
      userinfo: { enabled: false },
      attestClientAuth: { enabled: false },
      externalSigningSupport: { enabled: false },
      webMessageResponseMode: { enabled: false },
      resourceIndicators: {
        enabled: true,
        defaultResource: () => resource,
        useGrantedResource: () => true,
        getResourceServerInfo: (_ctx, resourceIndicator, client) => {
          if (resourceIndicator !== resource) {
            throw new errors.InvalidTarget();
          }
          const response: ResourceServer = {
            scope: 'openid profile email',
            audience: client.clientId,
            accessTokenTTL:
              ttlCache.get(client.clientId)?.accessTokenTtlSeconds ??
              currentSettings.accessTokenTtlSeconds,
            accessTokenFormat: 'jwt',
            jwt: { sign: { alg: 'RS256' } },
          };
          return response;
        },
      },
    },
  };

  // Reject any scope outside the three P0 scopes (including offline_access) with the standard
  // invalid_scope error before a grant or authorization code can be issued.
  const resourceIndicators = setup.features?.resourceIndicators;
  if (resourceIndicators !== undefined && typeof resourceIndicators === 'object') {
    const originalGetResourceServerInfo = resourceIndicators.getResourceServerInfo;
    resourceIndicators.getResourceServerInfo = (ctx, resourceIndicator, client) => {
      const disallowed = readRawScopeTokens(ctx).find(
        (scope) => !ALLOWED_SCOPES.includes(scope),
      );
      if (disallowed !== undefined) {
        throw new errors.InvalidScope('requested scope is not allowed', disallowed);
      }
      if (originalGetResourceServerInfo === undefined) {
        throw new errors.InvalidTarget();
      }
      return originalGetResourceServerInfo(ctx, resourceIndicator, client);
    };
  }

  const provider = new Provider(issuer, setup);
  (provider as unknown as { proxy: boolean }).proxy = true;

  // Keep the literal issueRefreshToken: () => false runtime defense while the pinned v9 release
  // additionally advertises the refresh_token grant type. Shape only the public Discovery
  // documents (never token issuance) so P0 discovery stays limited to authorization_code.
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.method !== 'GET') {
      return;
    }
    if (
      ctx.path !== '/.well-known/openid-configuration' &&
      ctx.path !== '/.well-known/oauth-authorization-server'
    ) {
      return;
    }
    const body = ctx.body;
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      return;
    }
    const document = body as Record<string, unknown>;
    if (Array.isArray(document.grant_types_supported)) {
      document.grant_types_supported = document.grant_types_supported.filter(
        (grantType) => grantType !== 'refresh_token',
      );
    }
    if (Array.isArray(document.scopes_supported)) {
      document.scopes_supported = document.scopes_supported.filter(
        (scope) => scope !== 'offline_access',
      );
    }
  });

  provider.on('session.saved', (session) => {
    const accountId = session.accountId;
    if (!accountId) {
      return;
    }
    const operation = (async () => {
      const existing = await getUserSessionByProviderUid(pool, session.uid);
      if (existing) {
        const settings = await getSettings(pool);
        if (!isUserSessionActive(existing, settings)) {
          return;
        }
      } else {
        const sessionModel = session as unknown as {
          new?: unknown;
          loginTs?: unknown;
        };
        const loginTs =
          typeof sessionModel.loginTs === 'number'
            ? sessionModel.loginTs
            : session.authTime();
        const isFreshLogin =
          sessionModel.new === true ||
          (typeof loginTs === 'number' &&
            Math.floor(Date.now() / 1000) - loginTs <= 60);
        if (!isFreshLogin) {
          return;
        }
      }
      await recordProviderSessionSaved(pool, {
        providerUid: session.uid,
        userId: accountId,
      });
    })().catch((error: unknown) => {
      logOidcFailure(oidcLogger, config,'session.saved', undefined, error);
    });
    trackPending(provider, operation);
  });

  provider.on('authorization.success', (ctx) => {
    const uid = ctx.oidc.session?.uid;
    if (!uid) {
      return;
    }
    const operation = touchUserSession(pool, uid).catch((error: unknown) => {
      logOidcFailure(oidcLogger, config,'authorization.success', ctx, error);
    });
    trackPending(provider, operation);
  });

  provider.on('grant.error', (ctx, error) => {
    logOidcFailure(oidcLogger, config,'grant.error', ctx, error);
  });

  provider.on('authorization.error', (ctx, error) => {
    logOidcFailure(oidcLogger, config,'authorization.error', ctx, error);
  });

  return {
    provider,
    userinfoResource: resource,
    invalidateClient(oauthClientId: string): void {
      ttlCache.delete(oauthClientId);
      const clientModel = provider.Client as unknown as {
        cacheClear?: (clientId: string) => void;
      };
      if (typeof clientModel.cacheClear === 'function') {
        clientModel.cacheClear(oauthClientId);
      }
    },
    async reloadSettings(): Promise<void> {
      currentSettings = await getSettings(pool);
    },
    setLogger(logger: OidcLogger): void {
      oidcLogger = logger;
    },
  };
}
