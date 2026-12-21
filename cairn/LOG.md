# Project Cairn 日志

本文件按时间倒序记录实质性进展——最新条目置顶，紧接本行之下。每条保持简短——只写摘要和指针；结论沉淀到 `cairn/<topic>.md`。

## 2026-12-21 · P0 本地合并到 main

- 分支 `2026-12-20-sso-idp-p0`（含 Python 互操作补验提交 `36bf7b6`）已本地合并到 `main`，merge commit `e117cce`；未推送远端。
- 合并前验证：`npm test` 315/315、typecheck/lint、E2E 2/2、Node 互操作退出码 0、Python 互操作退出码 0（Python 3.14.11 / Authlib 1.9.12）。
- 详见 `docs/验收对照.md`、`cairn/ROADMAP.md`。

## 2026-12-21 · Python 互操作补验通过

- 环境确认：Python 3.14.11 + requests 2.34.2 + Authlib 1.9.12；`tests/interop/python/test_oidc_flow.py` 首次运行暴露 Authlib 1.9 `JWTClaims.validate()` 不接受 `iss`/`aud` 参数。
- 修复：改用 `claims_options` 校验 `iss`/`aud`/`exp`，保留 `nonce` 校验；重新运行退出码 0，输出 `test:interop (python) OK — discovery/authorize/login/PKCE/token/JWKS/userinfo`。
- 更新 `docs/验收对照.md`：§12.1 至少 2 种语言客户端改为 Node + Python **PASS**，Python 环境限制待办已消除。

## 2026-12-21 · P0 实施完成并通过最终整分支审阅

- 19 个任务全部完成；最终审阅提出的 UserInfo 严格 audience、CSRF 专用密钥、有界 `x-request-id` 已修复并复审 clean。
- 验证：`npm test` 315/315、`typecheck`/`lint`/`build`、`test:e2e` 2/2、`test:interop` 退出码 0、`npm audit --audit-level=high` 0 漏洞；Python 互操作因无解释器未执行，仍为验收待办。
- 交付入口：`docs/验收对照.md`、`docs/运行维护.md`、`docs/superpowers/specs/2026-12-20-sso-idp-design.md`、`docs/superpowers/plans/2026-12-20-sso-idp-p0.md`；分支与后续待办见 `cairn/ROADMAP.md`。

## 2026-12-21 · 最终整分支审阅修复波（Controller Ruling）

- UserInfo 严格 audience：`aud` 与 `client_id` 必须同时存在且相等，解码出的 audience 作为 `jwtVerify` 的 `audience`，并确认 client 仍 active；新增 7 项聚焦测试。
- CSRF 密钥用途分离：`KeyLabel` 增加 `'csrf'`，OIDC/门户/管理台三处 CSRF HMAC 改用专用派生 key，OIDC Cookie KeyGrip 保留 `'cookie-signing'`；新增 5 项聚焦测试。
- 有界 `x-request-id`：合法字符集 + 长度 ≤64 才保留，否则回退 UUID；响应头与审计 `request_id` 同步；新增 4 项聚焦测试。
- 验证：`npm test` 315/315、`typecheck`/`lint`/`build` 通过、`test:e2e` 2/2、`test:interop` 退出码 0；Python 互操作仍因无解释器未执行。
- 未修 minors（admin session 非原子、user_agent/筛选无长度上限、无效令牌 GET 仍渲染表单）按 Ruling 留 P1；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-19-report.md` §7。

## 2026-12-21 · 完成 P0 Task 19：安全收口与 P0 验收对照

- 新增 `tests/security/hardening.test.ts`（11 项）：安全响应头/CSP、HTTPS 与 HTTP 双模式 Cookie、大写 scheme、CSRF 403、开放重定向、管理员隔离、P1 404/Discovery、错误响应与 pino redact、secret 一次性展示与 DB 无明文。
- 安全修复：全局 helmet；统一 `isSecureIssuer`；web 客户端缺 active secret 返回 `invalid_client` 而非 500；OIDC 事件日志改走 app pino；测试源码纳入 `typecheck`；清理互操作死代码；修正备份/快速开始文档措辞。
- 验证：`npm test` 299/299、`typecheck`/`lint`/`build` 通过、`test:e2e` 2/2、`test:interop` 退出码 0、`npm audit --audit-level=high` 0 漏洞。Python 互操作因无解释器未运行，记待办。
- 验收台账 `docs/验收对照.md` 逐条登记 §12 与 Deferred Minor triage；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-19-report.md`。

## 2026-12-21 · 完成 P0 Task 18：浏览器 E2E、跨语言互操作与重启持久化验收

- 新增 `playwright.config.ts`（chromium、workers=1、webServer 自启本地 app+测试库，`E2E_BASE_URL` 可复用外部实例）、E2E harness 与两个 spec：管理员 bootstrap→激活→登录→分组/用户/客户端/分配/激活→OIDC 回跳取 code→禁用拒绝→审计检索；账户门户会话查看/撤销、改密失效、退出清 Cookie。
- 新增 `tests/integration/restart-persistence.test.ts`：重启前后授权码仍可兑换、JWKS/签名密钥可用、SSO 与管理员 Cookie 可复用、已撤销会话仍无效；新增 `tests/helpers/listening-app.ts`。
- 新增 Node 互操作脚本与 `test:interop`（openid-client 真实 HTTP 全流程，退出码 0）、Python 互操作脚本与 requirements，并在 README/运行维护手册记录命令。
- 验证：`npm test` 288/288、`npm run typecheck`/`lint` 通过；`npm run test:e2e` 2/2 通过；`npm run test:interop` 退出码 0。Python 环境不可用（python/python3/py 均缺失），脚本未执行，记为验收待办。
- 详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-18-report.md`。

## 2026-12-21 · 修复 Task 17 审阅 Important：compose 弱默认口令与数据库端口默认暴露

- `compose.yaml` 的 `POSTGRES_PASSWORD` 改为 `${POSTGRES_PASSWORD:?...}` 必填失败形式，移除弱默认值；未设置/空值直接让 `docker compose config`/`up` 报错。
- 默认移除 postgres 的宿主端口映射；新增可选 `compose.db-port.yaml`，仅在显式叠加且设置 `POSTGRES_PORT` 时映射到 `127.0.0.1:<POSTGRES_PORT>`。`.env.example` 与 `docs/运行维护.md` 同步说明。
- 验证：未设/空口令均 exit 1 且提示明确；设强测试口令后 config 通过且 postgres 无 ports；覆盖文件无 `POSTGRES_PORT` 失败、设 5433 成功且绑定 127.0.0.1；`bash -n`、`npm run build` 通过。未启动生产 compose、未触碰真实数据。
- 详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-17-report.md` 修复报告章节。

## 2026-12-21 · 完成 P0 Task 17：容器化、迁移 CLI、备份恢复与运维文档

- 新增 `src/cli/migrate.ts` 与 `db:migrate` 脚本；`Dockerfile`（多阶段、非 root、HEALTHCHECK `/health/ready`）、`.dockerignore`、`compose.yaml`（app + postgres，8080/5432 与测试 5433 错开，先迁移后启动，不预置管理员/密钥）。
- 新增 `scripts/backup.sh` / `scripts/restore.sh`（UTC 时间戳、`--confirm` 防误恢复、`pg_dump -Fc` / `pg_restore --clean --if-exists`）；更新 `.env.example`、`README.md`、`docs/运行维护.md`。
- 验证：`bash -n`、 `docker compose config`、`npm run build`/`typecheck`/`lint` 通过；`TEST_DATABASE_URL=... npm test` 287/287 通过；`docker build -t sso-idp:p0 .` 成功。临时库冒烟：迁移两次幂等、`admin:init`、备份 49KB 非空、无 `--confirm` 被拒/有 `--confirm` 恢复成功并核对 `users`/`admin_users`；镜像启动后 `/health/live`、`/health/ready`、`/assets/app.css` 均 200。
- 环境限制记录：Dockerfile 的 `# syntax=docker/dockerfile:1` 会触发受限的外部前端镜像拉取，移除后构建成功；PowerShell 下 `npm.ps1` 被执行策略拦截，改用 `npm.cmd`。
- 详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-17-report.md`。

## 2026-12-21 · 修复 Task 16 审阅 Important：非法 datetime-local 输入返回 500

- 审计列表 `dateFilter` 在格式校验之外追加 `new Date(value).getTime()` 有效性检查；`2026-13-45T99:99` 等通过正则但无效的时间在路由层返回 400，不再把 Invalid Date 传给 pg。
- 新增聚焦测试：非法 from/to 返回 400 + no-store、无 500/RangeError，并断言没有 `audit_events` 查询发生；合法日期筛选仍 200。
- 定向 7/7、`typecheck`、`lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-16-report.md` §7。

## 2026-12-21 · 完成 P0 Task 16：审计查询页、清理任务与就绪检查收口

- 新增 `src/modules/admin/audit.ts` 与 2 个 ETA 模板：管理员专属只读审计列表（8 类筛选、50 条/页）与详情，metadata 读取时再脱敏，页面全部 no-store；`src/app.ts` 统一注册。
- 新增 `src/jobs/cleanup.ts`：`runCleanupOnce` 复用会话过期原语并清理过期 `oidc_models`/`login_failures`/`portal_sessions`/`admin_sessions`；`startCleanupJob` 用 setTimeout 串行调度、异常只记错误名、可 stop；`server.ts` 启停接线。
- `/health/ready` 默认检查 DB/migrations + active 签名密钥，失败 503 且不泄露细节；完整 36 文件 286/286 测试、`typecheck`、`lint`、`build` 通过；`test:e2e` 因仓库尚无 Playwright 配置/规格不可用（既有缺口）。
- 详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-16-report.md`。

## 2026-12-21 · 完成 P0 Task 15：管理控制台客户端、访问分配、会话、设置、密钥与管理员

- 新增 `src/modules/admin/{clients,sessions,settings,keys,admins}.ts` 与 8 个 `src/templates/admin/*.ejs`；`src/app.ts` 统一注册，所有 POST 走既有 CSRF 守卫，页面与 303 重定向均 no-store。
- 客户端一次性 secret、ROTATE/DELETE 二次确认、更新/状态/删除/轮换后 `runtime.invalidateClient`；会话列表与撤销（`admin_revoked`）；设置更新 `runtime.reloadSettings()`；密钥仅生成 `next`（重启生效、不导出私钥）；管理员 CREATE 确认、重置链接、改密撤销会话并清 Cookie。
- `renderAdminPage` 改为显式投影管理员字段，不再把 `passwordHash` 交给模板；审计仅白名单键，无 secret/密码/令牌/私钥。
- 新增 4 个测试文件并在 `admin-sessions.test.ts` 追加控制台测试；完整 34 文件 277/277 测试、`typecheck`、`lint`、`build` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-15-report.md`。

## 2026-12-21 · 完成 P0 Task 14：管理控制台基础（管理员登录、用户与分组）

- 新增 `src/modules/admin/{session-guard,views,auth,users,groups}.ts` 与 9 个 `src/templates/admin/*.ejs`；`sso_admin_session`（Path=/admin）守卫统一校验 CSRF（POST 失败 403）与会话，公开页仅登录/管理员激活/重置。
- 用户列表 q/status/page（20 条/页）、一次性激活与重置链接（no-store）、禁用/删除撤销 SSO 会话、DELETE 二次确认；分组增删改与成员管理，成员仅渲染显式字段不泄漏 passwordHash。
- `src/app.ts` 沿用 runtime && pool 装配块注册；`src/public/app.css` 追加控制台样式。ETA `layout()` 相对路径与视图 data `status` 键冲突两个陷阱记入 `cairn/fastify-web-routes.md`。
- 新增 23 项定向测试；完整 30 文件 256/256 测试、`typecheck`、`lint`、`build` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-14-report.md`。

## 2026-12-21 · 修复 Task 13 审阅 Minor：Cookie Secure 判定与简单错误页转义

- `src/modules/web/account.ts` 用 `new URL(issuer).protocol === 'https:'` 统一判定 CSRF/门户 Cookie 的 `Secure`，覆盖 `ISSUER=HTTPS://...` 这类 scheme 大写但校验通过的配置；`sendSimple` 改为经 `renderSimplePage`/`escapeHtml` 转义的固定 HTML，状态码与 ContentType 不变。
- 新增 2 项聚焦测试（大写 scheme 双 Cookie Secure、消息 HTML 转义）；定向 18/18 测试、`typecheck`、`lint` 通过；详情见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-13-report.md` §7。

## 2026-12-21 · 完成 P0 Task 13：用户激活、密码重置与 /account 自助门户

- 新增 `src/modules/sessions/portal-sessions.ts`（独立门户会话账本：只存 SHA-256、空闲 1800s/绝对 28800s、active 用户校验、`portal.session.created|revoked` 审计）与 `src/modules/web/urls.ts`（供 Task 14/15 复用的激活/重置 URL 辅助）。
- 新增 `src/modules/web/account.ts` 与 4 个 ETA 模板：激活/重置、登录、账户中心；状态变更全部 POST + CSRF 且输出自动转义；改密与重置均撤销 SSO 会话及门户会话（改密保留当前门户会话），单会话撤销严格限定本人账本。
- `src/app.ts` 在插件装配块内接入账户路由，`server.ts` 无需改动；Fastify async handler 返回未发送 Reply 会挂起请求的教训见 `cairn/fastify-web-routes.md`。
- 新增 16 项定向测试；完整 27 文件 231/231 测试、`typecheck`、`lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-13-report.md`。

## 2026-12-21 · 修复 Task 12 审阅问题：SSO 会话复用校验、绝对 TTL、切换账号与 Discovery 整形

- 在 login interaction policy 新增平台 check：复用已有 SSO 会话时校验账号可解析、账本会话 active（空闲/绝对超时）及客户端访问授权；`loadExistingGrant` 同样前置校验，失效时不触碰/保存 Session 与 Grant，避免 `session.saved` 刷新过期账本。`session.saved` 监听跳过非 active 账本，并仅对 fresh login（`new` 或 loginTs≤60s）在账本缺失时建档。
- `ttl.Session` 改为按 provider Session `exp` 计算剩余秒数（首存为绝对时长，后续不再滑动）；登录成功且交互存在旧会话快照时，清理 `interaction.session` 并 `revokeSessionByUid(..., 'relogin')`，确保同账号重登/切换账号得到全新 provider uid 与账本，不再落入 `/session/end/confirm` 分支；后台事件写操作纳入 `waitForOidcPending` 并在 app close 排空，避免测试清理死锁。
- 移除 `oidc-provider/lib/helpers/weak_cache.js` 私有依赖；保留 `issueRefreshToken: () => false`，改用 provider 公开 `use()` Koa 中间件在 Discovery 输出上过滤 `refresh_token`/`offline_access`。新增测试覆盖 access 撤销后复用拒绝、账本空闲/绝对过期强制重登、禁用用户旧会话回登录页、prompt=login 切换账号、refresh_token grant 拒绝；定向 28/28 测试、`typecheck`、`lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-12-report.md`。

## 2026-12-21 · 完成 P0 Task 12：OIDC Provider、JWT Access Token、自建 UserInfo 与登录交互

- 新增 `src/modules/oidc/provider.ts`/`interactions.ts`/`userinfo.ts`/`claims.ts`、`src/modules/web/csrf.ts`、`src/templates/login.ejs`、`src/public/app.css`；`src/app.ts` 用 middie 按路径分发 provider 回调并接入 ETA/静态资源/表单 Cookie，`src/server.ts` 启动接入密钥激活、runtime 与路由。
- 实现资源指示器默认 UserInfo 资源签发 RS256 JWT Access Token（`extraTokenClaims` 写 `sid=provider 会话 uid`）；自建 `/userinfo` 按 `kid` 验签并校验 active 用户、`openid` scope 与账本有效会话，支持公共客户端精确 Origin CORS；登录交互保留 login、去除 consent，CSRF/Cookie 属性、403 无权限页与 `authorization.denied` 审计齐备。
- v9 实测结论（parse/consent grant、refresh_token 宣告、Host 派生 URL、`Client.cacheClear` 缺失、fragment 错误、openid-client token_type 规范化）记入 `cairn/oidc-provider-integration.md`；新增 24 项定向测试，完整 25 文件 211/211 测试、`typecheck`、`lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-12-report.md`。

## 2026-12-21 · 修复 Task 11 审阅问题：访问分配的 UUID 规范化与并发锁

- `setClientAssignments` 的 group/user 存在性校验改为 `WHERE id = ANY($1::uuid[])` 并使用 `FOR KEY SHARE` 行锁，与 `deleteGroup` 的 `FOR UPDATE` 串行化，避免提交指向已删除分组的残留分配；恢复主键索引使用。
- 分配输入与查询参数统一规范化为小写 UUID；`subject_id` 始终存规范小写；`deleteGroup` 也规范化 id 以匹配文本列 `subject_id` 清理；`listClientAssignments`/`canUserAccessClient` 使用小写 UUID 保持一致。
- 新增聚焦测试：大写/混合 UUID 校验与规范化存储、非法 UUID 拒绝、与并发删除分组的锁串行化；聚焦 17/17 测试、`typecheck`、`lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-11-report.md`。

## 2026-12-21 · 完成 P0 Task 11：分组、应用访问分配与判定

- 新增 `src/modules/groups/service.ts`：`Group`、`createGroup`/`updateGroup`/`deleteGroup`/`listGroups`/`getGroupWithMembers`/`addGroupMember`/`removeGroupMember`；名称 trim+非空+无控制字符校验，重名抛 `GroupConflictError`，重复成员抛 `GroupMemberConflictError`，不存在抛 `GroupNotFoundError`/`GroupMemberNotFoundError`；删除同事务级联成员并清理指向该分组的 `application_assignments`（`subject_type='group'`）；成员列表过滤软删除用户。
- 新增 `src/modules/access/service.ts`：`AssignmentInput`、`setClientAssignments`（事务内校验 group/user 存在、旧分配全量替换、输入去重、`all` 的 `subject_id=''`、记录 `created_by_admin_id`）、`listClientAssignments`、`canUserAccessClient`（单条 SQL 同时校验用户 active 未删除、客户端 active、`all`/直接用户/所属分组匹配，默认 false）。
- 审计事件 `group.created|updated|deleted|member_added|member_removed`、`client.assignments_updated`（metadata 含 `{ count }`，白名单已覆盖无需扩展）。
- 新增 15 项集成测试（groups 7 + access 8）；完整 21 文件 185/185 测试、`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-11-report.md`。

## 2026-12-21 · 完成 P0 Task 10：客户端登记、secret 加密轮换与 Provider 元数据

- 新增 `src/modules/clients/service.ts`：`ClientType`/`Scope`/`ClientRecord`/`ProviderClientLoad`；`createClient`、`getClientByDbId`、`getClientByOauthClientId`、`listClients`、`updateClient`、`rotateClientSecret`、`setClientStatus`、`deleteClient`、`loadProviderClient`；参数化 SQL 与事务。
- 规则：`clientId=app_`+16B base64url；web secret=`sec_`+32B base64url，仅存 `encryptSecret` 密文与 `sha256(secret).hex` 前 16 位 fingerprint；密钥轮换同事务旧 active 行置 `revoked`（`revoked_at=now()`）并插入新 active 行；spa/native 无 secret 且固定 `token_endpoint_auth_method='none'`；scopes 去重、必含 openid、仅三者子集；redirect URIs 非空去重、绝对 http/https、无 fragment/凭证。
- `loadProviderClient` 仅返回 active 客户端，web 解密 active secret，metadata 含 `grant_types:['authorization_code']`、`response_types:['code']`、`id_token_signed_response_alg:'RS256'`、`require_auth_time:true`；public 客户端不含 `client_secret` 且 `application_type` 按 spa→web、native→native 映射。
- 审计事件 `client.created/updated/secret_rotated/status_changed/deleted`（`targetId`=内部 UUID，`client_id`=OAuth client_id；metadata 仅安全标识/fingerprint，无 secret 明文）；在 `audit/service.ts` 白名单最小新增 `clientType`。
- 新增 16 项测试（单元 7 + 集成 9）；完整 19 文件 170/170 测试通过，`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-10-report.md`。

## 2026-12-21 · 完成 P0 Task 9：PostgreSQL OIDC 适配器

- 新增 `src/modules/oidc/adapter.ts`：`createPostgresAdapter(pool)` 按模型返回 `Adapter`；`id_hash=sha256(id)`、payload 原样 JSONB、索引列兼容 camelCase/snake_case 并补充 provider 嵌套键（`sessionUid`、`session.uid`、`session.accountId`、`result.login.accountId`）；`find*/consume` 过滤过期；`consume` 原子标记 `consumed_at`，无行更新抛错；`find` 对已消费行附加 `consumed` 以支持库重放检测；`destroy` 按模型删除；`revokeByGrantId` 跨模型删除；`ReplayDetection.upsert` 原子 insert-if-absent，仅 `expires_at IS NOT NULL AND expires_at <= now()` 的过期行可覆盖，NULL 视为未过期冲突拒绝。
- 新增 10 项集成测试（并发 consume 仅一次成功、并发 ReplayDetection 仅一次成功、过期过滤、索引提取、destroy/revoke）；完整 154/154 测试通过，`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-9-report.md`。

## 2026-12-21 · 完成 P0 Task 8：用户 SSO 会话账本与撤销原语

- 新增 `src/modules/sessions/user-sessions.ts`：`UserSession`、`isUserSessionActive`（撤销/空闲/绝对超时，等于超时点视为过期）、`recordProviderSessionSaved`（首次固定 `created_at`/`absolute_expires_at`，冲突仅刷新 `last_seen_at`）、`touchUserSession`、`getUserSessionByProviderUid`、`listUserSessions`（`created_at DESC`，`activeOnly` 按注入 `now` 过滤）、`revokeSessionByUid`（撤销账本并删除对应 uid 的 Session/AuthorizationCode/Interaction，幂等无重复审计）、`revokeUserSessions`（撤销未撤销账本、删除该 `account_id` 全部 `oidc_models`，单条 `session.revoked` 审计 `{ count, reason }`）、`expireInactiveUserSessions`（事务内清理过期账本与对应 uid 模型，逐会话 `session.expired` 审计）。
- 所有时间边界比较使用传入 `now`（Date）参数，不依赖数据库 `now()`；审计仅写白名单元数据，无敏感值。
- 新增 7 项集成测试；完整 16 文件 144/144 测试通过，`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-8-report.md`。

## 2026-12-21 · 修复 Task 7 审阅问题：无密码管理员状态转换与 last-admin 不变式

- `setAdminDisabled` 仅允许 `status='active'` 禁用（pending/disabled 抛 `AdminStateError`）；仅允许 `status='disabled'` 且 `password_hash IS NOT NULL` 启用，杜绝待激活→禁用→启用的无密码 active 超管。
- last-admin 计数增加 `password_hash IS NOT NULL`，无密码记录不计入有效超管；`createAdminSession`/`getAdminSession` 拒绝/忽略无密码管理员。
- 新增回归测试（pending 禁用被拒且激活令牌仍可用；无密码 disabled 不可启用、无密码 active 不计入 last-admin；无密码管理员不可创建/读取会话）；聚焦 26/26 通过，`typecheck`、`lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-7-report.md`。

## 2026-12-21 · 完成 P0 Task 7：管理员初始化、管理员认证与会话

- 新增 `src/modules/admins/service.ts`：`AdminUser`、`bootstrapFirstAdmin`（已有任意管理员抛 `AdminAlreadyInitializedError`，24h 激活令牌）、`createAdminUser`/`listAdmins`、激活与 1h 密码重置令牌（策略先校验、一次性消费）、`changeAdminPassword`、`authenticateAdmin`（复用 IP 限速/锁定/禁用规则，写 `admin.login`）、`setAdminDisabled`（最后 active 超管抛 `LastAdminError`）。
- 新增 `src/modules/admins/sessions.ts`：32 字节 base64url 令牌仅存 SHA-256；空闲 1800s/绝对 28800s（边界视为过期）；校验管理员 active 且未锁定并推进 `last_seen_at`；单会话与批量撤销（可保留当前会话）写 `admin.session.revoked`；改密/重置/禁用同事务撤销全部会话。
- 新增 `src/cli/admin-init.ts` 与 `npm run admin:init`：加载配置→迁移→确保签名密钥→创建首个待激活管理员并打印 `${issuer}/admin/activate/${token}` 与过期时间；失败退出码 1（CLI 成功/重复已冒烟验证）。
- 审计事件：`admin.created/activated/login/disabled/enabled/password_reset_issued/password_reset/password_changed/session.revoked`，仅白名单元数据，不写密码/原始令牌/哈希。
- 新增 23 项集成测试（`admins.test.ts` 16、`admin-sessions.test.ts` 7）；完整 134/134 测试、`npm run typecheck`、`npm run lint`、`npm run build` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-7-report.md`。

## 2026-12-21 · 修复 Task 6 审阅问题：并发状态校验、等时校验与过期重锁

- `authenticateUser` 成功路径在事务内 `SELECT ... FOR UPDATE` 重读用户，并发禁用返回 `disabled`、并发锁定返回 `locked`（不写 `last_login_at`/不覆盖锁定），错误密码路径对并发锁定同样返回 `locked` 且不延长锁定。
- disabled/locked 拒绝分支也执行等价 Argon2 校验（有哈希用 `verifyPassword`，无哈希用 `dummyVerifyPassword`），降低账号状态时间侧信道。
- 锁定过期后错误密码使 `failed_login_count` 达到 `maxFailedAttempts` 时重新设置 `locked_until = now + lockoutMinutes`（不重置计数），未达阈值不延长旧 `locked_until`。
- 新增并发禁用/并发锁定/等价校验计数/过期阈值重锁测试（`tests/integration/authenticate.test.ts` 17 项通过）；`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-6-report.md`。

## 2026-12-21 · 完成 P0 Task 6：用户密码认证、锁定与限速

- 新增 `src/modules/accounts/throttle.ts`：`identifierHash`（SHA-256 hex）、`countRecentFailures`（按 IP/标识滑动窗口计数）、`recordLoginFailure`（写入 `login_failures`，仅存哈希与 IP）。
- 新增 `src/modules/accounts/authenticate.ts`：`authenticateUser` 串联 IP 限速（达到 `ipFailureLimit` 返回 `rate_limited`）、未知邮箱 dummy 校验与失败记录、disabled/deleted/pending 返回 `disabled`、`locked_until > now` 返回 `locked`、错误密码递增失败计数并在达到 `maxFailedAttempts` 时锁定 `lockoutMinutes`、锁定到期后正确密码恢复 active 并清计数、成功更新 `last_login_at` 且不建会话；始终写 `user.login` 审计（metadata 仅 `{ reason }`，不写密码/原始邮箱）。
- 新增 `tests/integration/authenticate.test.ts`（13 项）；完整 107/107 测试通过，`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-6-report.md`。

## 2026-12-20 · 完成 P0 Task 5：用户目录与账号生命周期

- 新增 `src/modules/accounts/users.ts`：邮箱规范化（trim + NFKC + 小写，非法抛 `InvalidEmailError`）、`User`/`UserStatus` 模型与错误类（`EmailConflictError`/`UserNotFoundError`/`UserStateError`/`PasswordPolicyError`/`InvalidCurrentPasswordError`），用户创建/查询/分页/资料更新/状态/解锁/软删除、激活与重置令牌（24h/1h，密码策略先校验再消费，同事务写审计）、本人改密。
- 审计事件：`user.created|updated|disabled|enabled|unlocked|deleted|activation_issued|activated|password_reset_issued|password_reset|password_changed`，仅写白名单元数据（邮箱掩码，无密码/令牌）。
- 新增 `tests/unit/email.test.ts`（4 项）与 `tests/integration/users.test.ts`（11 项）；完整 94/94 测试通过，`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-5-report.md`。

## 2026-12-20 · 修复 Task 4 审阅问题：签名密钥测试移除真实时钟依赖

- `tests/integration/signing-keys.test.ts` 的 `getProviderJwks` 断言改为显式传入固定时间 `2026-12-20T01:00:00Z`，避免退役密钥 `not_after` 固定值导致的时间炸弹；9/9 测试、`typecheck`、`lint` 通过。
- 详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-4-report.md`。

## 2026-12-20 · 完成 P0 Task 4：签名密钥生命周期与 JWKS

- 新增 `src/modules/keys/service.ts`：`ensureInitialSigningKey`（幂等创建 active RS256 密钥）、`assertActiveSigningKey`、`createNextSigningKey`（已有 next 先撤销）、`activatePendingSigningKey`（按 `signingKeyRetentionSeconds` 设置 retired 的 `not_after`）、`listSigningKeys`、`getPublicJwks`、`getProviderJwks`。
- 私钥用 `encryptSecret` 加密存 `private_key_ciphertext`；公钥 JWK 仅含 `kid/kty/n/e/alg/use`，provider JWK active 排第一并附带过期退役密钥，`not_after` 之后不再发布。
- 新增 9 项集成测试，完整 79/79 测试通过，`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-4-report.md`。

## 2026-12-20 · 完成 P0 Task 3：安全基础、一次性令牌与审计服务

- 新增 `migrations/0002_audit_immutable.sql`（`reject_audit_mutation()` 与 append-only 触发器）、`src/modules/keys/keyring.ts`（HKDF-SHA256 派生与 AES-256-GCM 密文封包）、`src/modules/accounts/password.ts`（密码策略、Argon2id 哈希/校验与 dummy 校验）、`src/modules/accounts/one-time-tokens.ts`（SHA-256 摘要落库、重签发失效、原子消费）、`src/modules/audit/service.ts`（白名单脱敏、写入与筛选分页查询）。
- 新增 35 项测试通过，完整 70/70 测试通过，`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-3-report.md`。

## 2026-12-20 · 修复 Task 2 审阅问题：连接池 idle client 错误监听

- `createPool` 附加 `error` 监听（支持可选 `onError`，默认写 stderr 且不输出连接串/密码），避免 PostgreSQL 重启或网络中断时未捕获异常导致进程崩溃；新增 `tests/unit/pool.test.ts` 覆盖监听挂载、无未捕获异常、默认日志与回退。
- 聚焦测试 12/12 通过（pool + health），`npm run typecheck`、`npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-2-report.md`。

## 2026-12-20 · 完成 P0 Task 2：数据库迁移、连接池、系统设置与就绪检查

- 新增 `compose.test.yaml`（PostgreSQL 16-alpine 测试库 5433）、`migrations/0001_init.sql`（设计 §8 全表/约束/部分唯一索引、`organization_id`、`login_failures`、默认系统设置）、`src/db/pool.ts`（`Db`/`createPool`/`withTransaction`/`checkDatabaseReady`）、`src/db/migrate.ts`（advisory lock + `schema_migrations`）与 `src/modules/settings/service.ts`（`SecuritySettings`/`DEFAULT_SETTINGS`/`getSettings`/`updateSettings`）。
- `buildApp` 支持传入 `pool` 自动注册数据库 `/health/ready`；`server.ts` 启动校验迁移并关闭连接池；`vitest.config.ts` 串行执行测试文件避免共享测试库竞争。
- 31/31 测试通过（含 21 项新增/更新的数据库集成测试），`npm run typecheck`、`npm run lint`、`npm run build` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-2-report.md`。

## 2026-12-20 · 完成 P0 Task 1：工程基础、配置与存活检查

- 搭建 TypeScript ESM 工程（依赖精确锁定、Vitest、ESLint、tsconfig），实现 `src/config.ts` 环境变量校验、`src/app.ts` Fastify 应用与 `/health/live`、可选 `/health/ready`、`src/server.ts` 启动与优雅关闭。
- 15/15 测试通过，`npm run typecheck` 与 `npm run lint` 通过；详见 `.superpowers/sdd/2026-12-20-sso-idp-p0/task-1-report.md`。

## 2026-12-20 · 完成 P0 分步实施计划（待评审）

- 设计文档实施细化至 v0.2：`pg` + 参数化 SQL、主表 `organization_id` 预留、`/account` 独立门户会话、JWT Access Token 携带 `sid` 并由 UserInfo 校验。
- 实施计划见 `docs/superpowers/plans/2026-12-20-sso-idp-p0.md`（19 个 TDD 任务）；待用户评审并选择执行方式后进入实现。

## 2026-12-20 · 设计文档获批，确认两项需求调整

- `docs/superpowers/specs/2026-12-20-sso-idp-design.md` 获批；客户端 secret 改为受主密钥保护的密文存储，P0 单 active secret，双 secret 过渡移至 P1。
- 需求文档升至 v1.1 并追加修订说明；下一步按设计编写 P0 分步实施计划。
- 详见 `docs/需求文档.md`、`cairn/requirements.md`、`cairn/ROADMAP.md`。

## 2026-12-20 · 选定方案 A 并形成 P0 设计初稿

- 选定 `oidc-provider` + 模块化单体；设计文档见 `docs/superpowers/specs/2026-12-20-sso-idp-design.md`（待评审）。
- 构建者检查仅提出两项需确认的需求调整：客户端 secret 密文存储、P0 单 active secret（双 secret 过渡推迟 P1）。
- 决策理由与方案对比见设计文档第 4、5、16 节。

## 2026-12-20 · 需求基线 v1.0 确认

- 确认管理员模型、令牌/会话默认值、平台与业务职责边界、容量与合规基线；需求文档定稿为 v1.0（P0 范围）。
- P0 默认：仅超级管理员、邮箱登录、RS256 JWT、单实例容器部署；P1/P2 细化项后续再立项。
- 详见 `cairn/requirements.md` 与 `docs/需求文档.md` 第 13 节。

## 2026-12-20 · 确认技术栈与 P0 部署形态

- P0 采用 TypeScript / Node.js + PostgreSQL，容器化单实例部署，不要求多实例高可用；关键状态全部持久化。
- 详见 `cairn/requirements.md`。

## 2026-12-20 · 确认 P0 不接 SMTP

- P0 平台不发送邮件；邀请激活与密码重置由管理员生成一次性链接并转交；SMTP、邮箱验证与自助找回列入 P1。
- 详见 `cairn/requirements.md`。

## 2026-12-20 · 确认用户仅由管理员创建或邀请

- P0 不开放自助注册，用户由管理员创建或邀请并通过一次性激活设置密码；自助注册与邮箱域名限制列入 P1 评估。
- 详见 `cairn/requirements.md`。

## 2026-12-20 · 确认单组织多应用

- P0 按“单组织、多应用”设计，不做多租户隔离，数据模型预留组织维度，多租户列入 P2。
- 详见 `cairn/requirements.md`。

## 2026-12-20 · 确认 P0 受控上线定位

- P0 按受控上线收敛：密码登录、标准 OIDC、基础管理与审计；MFA、refresh token、RP-Initiated Logout 留在 P1。
- 详见 `cairn/requirements.md`。

## 2026-12-20 · 明确通用 IdP 边界并清理旧挡板

- 确认平台独立于具体业务；Agent Web Server / Client 是首个计划接入的业务，但不进入平台设计、首期范围与验收。
- 移除旧挡板的 Agent 绑定与 `/sso/userinfo` 兼容内容：`src/` 由用户删除，清理 `package.json`、`.env`，重写 `README.md`。
- 修正 `docs/需求文档.md` 中的旧实现表述与 P0 说明；结论见 `cairn/requirements.md`。

## 2026-12-20 · 初始化 Project Cairn

- 初始化 Project Cairn 结构。
- 历史迁移模式：`start_fresh`。
- 详见 `AGENTS.md` 和 `.cairn/config.yaml`。
