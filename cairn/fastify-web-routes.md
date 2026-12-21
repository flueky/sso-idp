---
type: project_topic
status: active
summary: "Fastify 服务端渲染路由的装配顺序、CSRF 双重提交与 Reply 发送约束。"
tags: [fastify, web, csrf, pitfalls]
contains: [decision, lesson]
created: "2026-12-21"
updated: "2026-12-21"
related: [ROADMAP.md]
authoring_mode: ai_generated
---

# Fastify Web 路由约定（Task 12/13）

来源：`.superpowers/sdd/2026-12-20-sso-idp-p0/task-12-report.md`、`.superpowers/sdd/2026-12-20-sso-idp-p0/task-13-report.md`。

## Current Conclusions

- 交互、UserInfo、账户路由统一在 `src/app.ts` 的 `runtime && pool` 装配块内注册：先注册 `@fastify/cookie`、`@fastify/formbody`、`@fastify/view`（ETA 模板根 `src/templates`）、`@fastify/static`、`@fastify/middie`，再注册业务路由。`src/server.ts` 只负责把 config/pool/runtime 传给 `buildApp`，不应二次注册，否则重复路由报错。
- 所有状态变更表单沿用 `createCsrf`/`verifyCsrf` 双提交方案，签名密钥为 `deriveKey(appMasterKey, 'csrf')`（独立于 OIDC Cookie KeyGrip 的 `'cookie-signing'`），Cookie `sso_csrf`（Path=/、HttpOnly、SameSite=Lax、https issuer 加 Secure），字段名 `_csrf`。
- 门户、管理员、provider SSO 三套会话分别落 `portal_sessions`/`admin_sessions`/`user_sessions` 及各自 Cookie，互不复用；原始令牌只经 Cookie 返回一次，DB 只存 SHA-256。
- 模板用 ETA `<%= %>` 自动 HTML 转义；鉴权/业务错误统一文案，不泄漏账号存在性；审计 metadata 只用白名单键。

## Lessons

- **CSRF 密钥用途分离**：CSRF HMAC 与 OIDC Cookie KeyGrip 不应共用 `cookie-signing`；最终审阅后改用专用 `'csrf'` HKDF label，现有 CSRF Cookie 会失效一次，合并前重签即可。
- **async handler 必须发送 Reply**：仅调用 `reply.code(303).header('location', ...)` 后 `return reply` 而不 `.send()`，Fastify 不会结束响应，请求挂起并在测试里表现为 15s 超时（Task 13 三个用例因此失败）。分支退出前必须 `.send()`，或返回 `reply.send()` / `reply.view()`。
- **测试断言要与简报边界一致**：简报规定门户会话只要求用户 active 且未删除；额外断言“锁定用户失效”会与实现契约不符。应按契约删减断言，而不是反向扩大实现范围。
- **ETA `layout()` 路径相对当前模板目录**：在 `src/templates/admin/*.ejs` 内写 `layout('admin/layout.ejs')` 会解析为 `src/templates/admin/admin/layout.ejs` 并抛 `EtaFileResolutionError`（Task 14 实测）。同目录布局应写 `layout('layout.ejs')`。
- **视图 data 的 `status` 键会被当成 HTTP 状态码**：若统一渲染函数用 `options.status ?? 200` 设置响应码，列表筛选参数也命名为 `status` 会导致 `FST_ERR_BAD_STATUS_CODE`（空字符串）。筛选字段应改名（如 `statusFilter`），与 HTTP 状态字段分离。
- **管理台一次性值与重定向都要 no-store**：一次性 secret/链接页面由 `renderAdminPage` 统一 `preparePage`；POST 成功后的 303 重定向分支也必须显式 `preparePage(reply)`，否则 `Cache-Control` 缺失（Task 15 实测约定）。管理员视图数据只投影 `{id, email, displayName, role, status}`，不把 `passwordHash` 传入模板。
- **筛选参数空串要先归一**：`queryString()` 对缺失参数返回 `''`，直接交给 zod 的 `enum()`/`datetime()` 会判为 400；审计列表所有可选筛选先转 `undefined`，非法值才返回错误页（Task 16 实测）。`<input type="datetime-local">` 输出 `YYYY-MM-DDTHH:mm` 不含时区，时间筛选需同时接受该格式与完整 ISO 时间戳。
- **日期格式合法不等于日期有效**：`2026-13-45T99:99` 能匹配 `YYYY-MM-DDTHH:mm` 正则，但 `new Date()` 为 Invalid Date；直接作为 pg 参数会在序列化时抛 `RangeError`，管理端点返回 500（Task 16 审阅修复）。校验必须同时检查 `!Number.isNaN(new Date(value).getTime())`，非法值在路由层返回 400。
- **登录失败重渲染不回填邮箱**：`/account/login` 与 `/interaction/:uid` 的失败响应重渲染的是空表单（只保留错误提示与新的 CSRF）。浏览器 E2E 在连续尝试不同密码时必须重新填写邮箱，第二次只改密码会以空邮箱提交并再次失败（Task 18 实测）。
- **安全响应头必须在路由之前注册**：`@fastify/helmet` 虽由 fastify-plugin 打破封装，但 `onRequest` 钩子只作用于注册之后声明的路由；在 `src/app.ts` 中必须先 `await app.register(fastifyHelmet, ...)`，再声明 health/业务路由，否则早期路由没有 CSP/HSTS 等头（Task 19 实测）。CSP 指令不使用 `unsafe-inline`，HSTS 仅 HTTPS issuer 开启。
- **Cookie Secure 判定统一走 URL protocol**：`issuer.startsWith('https://')` 会漏判 `HTTPS://idp.test`（`loadConfig` 会校验通过但保留原串）；统一用 `new URL(issuer).protocol === 'https:'`（Task 19 在 `config.ts` 导出 `isSecureIssuer`），CSRF/portal/admin/provider 四类 Cookie 一起覆盖。
- **CSRF HMAC 密钥必须与 Cookie KeyGrip 分离**：CSRF 双提交签名与 OIDC Cookie KeyGrip 虽构造不同，但共用 `cookie-signing` 派生 key 违反用途分离；`KeyLabel` 增加 `'csrf'`，OIDC/门户/管理台三处调用方统一改用专用 key，Cookie KeyGrip 保留 `'cookie-signing'`（最终审阅修复波）。切换会使旧 CSRF cookie 失效，合并前可接受。
- **客户端 `x-request-id` 必须有界**：`genReqId` 若直接 trim 后回显，未认证调用方可自选审计关联 ID；用 `/^[A-Za-z0-9._:-]{1,64}$/` 约束，非法/超长回退 `randomUUID()`，响应头与审计 `request_id` 同步（最终审阅修复波）。
