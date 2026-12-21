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
- 自定义 `loadExistingGrant` 在无 consent 策略下按请求自动授予 OIDC scope 与 resource scope，并 `grant.save()`；否则 `interactions` 阶段会因 grant 无 scope 报 `access_denied`，且 code 缺少 grantId。复用已有会话前须先校验账号 active、账本会话 active（空闲/绝对）与客户端访问授权，失效时返回 `undefined` 且不触碰 Session/Grant。
- login prompt 追加平台 checks（账号不可用、账本会话失效、应用访问已撤销）强制重新登录；已有会话的 403/超时/切换账号路径都必须先回登录页而不是直接签发 code 或进入 500。
- 每次成功登录若交互带旧 `session` 快照，先清空 `interaction.session` 并 `revokeSessionByUid(oldUid,'relogin')`，让 resume 建立全新 provider uid 与账本（同时避开 `/session/end/confirm` 分支）。
- `ttl.Session` 使用 provider Session 已存 `exp` 返回剩余秒数：首次保存为完整绝对时长，后续保存不滑动；`session.saved` 监听器对非 active 账本不刷新 `last_seen_at`，账本缺失时仅在 fresh login 建档。
- 关闭所有 P1 特性（含默认开启的 `devInteractions`、`dPoP`、`rpInitiatedLogout`、`pushedAuthorizationRequests`、`userinfo`）并显式设置 `features` 布尔对象，才能满足 Discovery 只声明 P0。
- UserInfo 自建：`jose` 按 `kid` 从 `getPublicJwks` 取公钥验 RS256，随后校验 `iss`/`exp`/`scope` 含 `openid`/`sub`、用户 active、`sid` 对应账本会话 active；严格校验 `aud` 与 `client_id` 同时存在且相等，并把 aud 作为 `jwtVerify` 的期望 audience、确认客户端仍 active；CORS 只对 active 公共客户端已登记 redirect URI 的精确 Origin 返回。

## Lessons

- **去 consent 不等于自动授权**：v9 只有 consent prompt 的提交动作会 `grant.addOIDCScope/addResourceScope`；移除 consent 后必须自定义 `loadExistingGrant`（或等价逻辑）补 scope 并保存。
- **`issueRefreshToken: () => false` 会副作用宣告 `refresh_token` grant type**：v9 `collectGrantTypes` 比较该函数与默认引用，不同即加入 `refresh_token`。不要在运行时依赖内部 `weak_cache`；保留 `issueRefreshToken: () => false` 作为运行时防线，并用 provider 公开的 Koa `use()` 后置中间件对 Discovery 响应对象过滤 `refresh_token`（及 `offline_access`），使公开元数据只宣告 P0 能力。
- **已有会话复用的 `session.saved` 副作用**：v9 对已存在 Session 每次请求都会保存并触发 `session.saved`；若监听器无条件 `recordProviderSessionSaved` 会刷新 `last_seen_at`，把刚判定空闲过期的会话“救活”。监听器必须跳过非 active 账本，且只在 fresh login 时补齐缺失账本。
- **登录成功后的 provider 会话重置**：`prompt=login` 切换账号会触发 v9 `end_session_confirm` 自动表单；在平台登录 POST 中清空 `interaction.session` 并删除/撤销旧 provider Session 与账本，可统一解决切换账号与超时重登，得到新 provider uid、新账本和正确绝对过期。
- **异步事件写入需可排空**：`session.saved`/`authorization.success` 的后台 DB 写入应在 app close 时通过 `waitForOidcPending` 排空，避免优雅关闭或测试 TRUNCATE 与未完成查询产生锁竞争。
- **`urlFor` 使用请求 Host/protocol**：`ctx.oidc.urlFor` 基于 Koa `ctx.href`。为满足“绝不信任 Host”，在 provider 分发前固定 `host`/`x-forwarded-host`/`x-forwarded-proto` 为配置 issuer 并开启 `provider.proxy = true`；测试需覆盖 Host 伪造。
- **v9 无 `provider.Client.cacheClear`**：客户端更新/失效以每次 `Client.find` 走 adapter 重新 `loadProviderClient` + 自维护 TTL Map 为准（dynamicClients LRU 按 metadata hash 索引，旧条目不会被复用）；`invalidateClient` 只在方法存在时调用。
- **错误响应位置**：`response_type=token` 被拒时 v9 将 `error=unsupported_response_type` 放 fragment（`#...`），不是 query；`offline_access` 默认会被静默剥离，Task 12 在资源解析钩子检查原始 scope 并以 `invalid_scope` 拒绝。
- **`openid-client` 规范化**：`authorizationCodeGrant` 返回的 `token_type` 为小写 `bearer`（RFC 6749 §7.1），原始 token 端点响应仍为 `Bearer`；测试断言原始响应用 raw fetch，SDK 验证用 openid-client。
- **客户端适配器缺 active secret 不能抛裸 Error**：`loadProviderClient` 对 web 客户端但无 active secret 若 `throw new Error(...)`，会被 provider 映射为 500 `server_error`；应返回 `undefined`，让 provider 返回标准 401 `invalid_client`（Task 19 修复并加测试）。
- **provider 事件日志必须注入 app pino**：`grant.error`/`authorization.error`/`session.saved` 等事件不在请求生命周期内，用 `console.warn` 会绕开 pino redact 与日志级别；通过 `OidcRuntime.setLogger(app.log)` 注入同一 logger，记录只含固定非敏感字段（Task 19 修复并加测试）。
- **UserInfo audience 必须双向绑定而非只查一致性**：仅比较 `aud` 与 `client_id` 是否相等不足以在未来 claim 形状变化时保持约束；先用 `decodeJwt` 解出两者并要求均为同一非空字符串，把该值作为 `jwtVerify` 的 `audience` 参数，验证后再复查已验证 payload，并查库确认 client 仍 active（最终审阅修复波实测）。P0 令牌均含两个相等字符串 claim，数组 aud 或禁用客户端一律 401。
