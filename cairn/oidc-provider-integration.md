---
type: project_topic
status: active
summary: "oidc-provider v9.16.2 在 P0 集成中的实测行为、适配决策与陷阱。"
tags: [oidc, oidc-provider, decisions, pitfalls]
contains: [decision, lesson]
created: "2026-12-21"
updated: "2026-12-21"
related: [ROADMAP.md]
authoring_mode: ai_generated
---

# oidc-provider v9 集成（Task 12 实测）

来源：`docs/superpowers/specs/2026-12-20-sso-idp-design.md` §6.2/§6.4、`.superpowers/sdd/2026-12-20-sso-idp-p0/task-12-report.md`；锁定版本 `oidc-provider@9.16.2`。

## Current Conclusions

- Provider 通过 `@fastify/middie` 根路径中间件分发：仅 `/.well-known/openid-configuration`、`/.well-known/oauth-authorization-server`、`/.well-known/jwks.json`、`/oauth2/authorize`（含 `/:uid` resume）、`/oauth2/token` 交给 `provider.callback()`，其余 `next()` 交给 Fastify。
- JWT Access Token 使用 `features.resourceIndicators`（默认资源 `${issuer}/resources/userinfo`，`accessTokenFormat:'jwt'`、`jwt.sign.alg:'RS256'`、`audience: client_id`），用官方 `extraTokenClaims(ctx, token)` 返回 `{ sid: token.sessionUid }`，`sid` 为 provider 会话 uid，与 `user_sessions.provider_uid` 对账。
- 自定义 `loadExistingGrant` 在无 consent 策略下按请求自动授予 OIDC scope 与 resource scope，并 `grant.save()`；否则 `interactions` 阶段会因 grant 无 scope 报 `access_denied`，且 code 缺少 grantId。
- 关闭所有 P1 特性（含默认开启的 `devInteractions`、`dPoP`、`rpInitiatedLogout`、`pushedAuthorizationRequests`、`userinfo`）并显式设置 `features` 布尔对象，才能满足 Discovery 只声明 P0。
- UserInfo 自建：`jose` 按 `kid` 从 `getPublicJwks` 取公钥验 RS256，随后校验 `iss`/`exp`/`scope` 含 `openid`/`sub`、用户 active、`sid` 对应账本会话 active；CORS 只对 active 公共客户端已登记 redirect URI 的精确 Origin 返回。

## Lessons

- **去 consent 不等于自动授权**：v9 只有 consent prompt 的提交动作会 `grant.addOIDCScope/addResourceScope`；移除 consent 后必须自定义 `loadExistingGrant`（或等价逻辑）补 scope 并保存。
- **`issueRefreshToken: () => false` 会副作用宣告 `refresh_token` grant type**：v9 `collectGrantTypes` 比较该函数与默认引用，不同即加入 `generic refresh_token`。需在保留恒 false 回调的同时从 `configuration.grantTypes` 移除（Task 12 通过锁定版本的内部 `weak_cache` 做最小适配，升级需复核）。
- **`urlFor` 使用请求 Host/protocol**：`ctx.oidc.urlFor` 基于 Koa `ctx.href`。为满足“绝不信任 Host”，在 provider 分发前固定 `host`/`x-forwarded-host`/`x-forwarded-proto` 为配置 issuer 并开启 `provider.proxy = true`；测试需覆盖 Host 伪造。
- **v9 无 `provider.Client.cacheClear`**：客户端更新/失效以每次 `Client.find` 走 adapter 重新 `loadProviderClient` + 自维护 TTL Map 为准（dynamicClients LRU 按 metadata hash 索引，旧条目不会被复用）；`invalidateClient` 只在方法存在时调用。
- **错误响应位置**：`response_type=token` 被拒时 v9 将 `error=unsupported_response_type` 放 fragment（`#...`），不是 query；`offline_access` 默认会被静默剥离，Task 12 在资源解析钩子检查原始 scope 并以 `invalid_scope` 拒绝。
- **`openid-client` 规范化**：`authorizationCodeGrant` 返回的 `token_type` 为小写 `bearer`（RFC 6749 §7.1），原始 token 端点响应仍为 `Bearer`；测试断言原始响应用 raw fetch，SDK 验证用 openid-client。
