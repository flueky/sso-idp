# sso-idp P0 技术设计

| 项目 | 内容 |
|---|---|
| 文档状态 | 已批准 |
| 批准日期 | 2026-12-20 |
| 版本 | 0.2 |
| 日期 | 2026-12-20 |
| 需求基线 | `docs/需求文档.md` v1.1 |
| 修订说明 | v0.2：数据访问改为 `pg` + 参数化 SQL；核心主表增加 `organization_id` 预留维度；`/account` 使用独立门户会话；JWT Access Token 必须携带 `sid` 并由 UserInfo 校验 |
| 架构方案 | 方案 A：`oidc-provider` + 模块化单体 |

## 1. 意图与目标

本设计把 v1.0 需求基线落成一个可独立部署、受控上线的通用 OIDC IdP。P0 的目标是：

- 提供标准 OIDC Authorization Code + PKCE 登录，服务端 Web 机密客户端与 SPA/桌面/移动公共客户端都可以用现成 OIDC 库接入。
- 提供最小但完整的管理能力：用户创建/邀请、分组、应用/客户端管理、应用访问授权、平台管理员控制台、签名密钥与安全策略、审计日志。
- 关键状态全部持久化到 PostgreSQL，单实例容器启动、重启可恢复。
- 不绑定具体业务，不保留旧挡板的共享密钥接口，不实现 P1/P2 能力。

## 2. 范围

### 2.1 P0 包含

- 单组织、多应用。
- 邮箱 + 密码登录；仅管理员创建/邀请用户；管理员生成一次性激活与密码重置链接（不发邮件）。
- 平台 SSO 会话与用户自助会话查看/撤销；管理员会话管理。
- OIDC Discovery、JWKS、Authorization、Token、自建 UserInfo。
- Authorization Code + PKCE（公共客户端强制 PKCE，机密客户端可选）；ID Token 与 Access Token 均为 RS256 JWT；无 refresh token。
- 分组管理与“全员 / 指定分组 / 指定用户”应用访问授权，默认拒绝。
- 客户端管理：`client_id`、`client_secret`、精确 redirect URI、允许 scope、secret 轮换、应用访问分配。
- 管理控制台（服务端渲染），只存在超级管理员角色；首个管理员通过 CLI 初始化。
- 审计日志、健康检查、结构化日志、签名密钥管理、数据库迁移、备份/恢复脚本。
- 受控网络内 HTTP + IP 测试模式（显式开关），默认强制 HTTPS/可信反向代理。

### 2.2 P0 不包含

- 自助注册、邮箱验证、SMTP 发信、自助找回密码。
- MFA、管理员 MFA、应用管理员/审计员委派、管理 REST API。
- refresh token、`offline_access`、Token 撤销/自省端点、RP-Initiated Logout、同意页、设备授权、`client_credentials`、动态客户端注册。
- 多租户、SAML、SCIM、LDAP/AD、上游身份源、Webhook、指标监控、高可用。
- 业务角色和业务权限管理；这些由业务应用自行维护。

### 2.3 反目标

- 不把任何具体业务（包括首个接入业务）的字段、跳转或兼容接口写进平台。
- 不在进程内存保存唯一状态，不依赖进程重启后丢失的数据完成登录授权。
- 不在日志、错误响应、URL 中暴露密码、客户端 secret、授权码、access token、Cookie 等敏感值。

## 3. 约束

- 技术栈：TypeScript / Node.js、Fastify、`oidc-provider`、PostgreSQL。
- 部署：单个应用容器 + PostgreSQL；P0 不要求多实例高可用。
- 运行环境：Node.js 当前 LTS（`engines` 至少 >= 22），npm 管理依赖并提交锁文件。
- 管理界面与登录/激活/账户页面使用服务端渲染，不引入独立 SPA 工程。
- 所有时间校验基于服务端 UTC 时间；数据库使用 `timestamptz`。

## 4. 方案选择

考虑了两种实现路线：

- **方案 A（已选）**：`oidc-provider` 负责 OIDC/OAuth 协议状态机，平台自建账号、会话、客户端、授权、审计和管理控制台，使用模块化单体 + 单容器部署。
- **方案 B（未选）**：完全自研协议端点。数据模型更自由，但必须自行承担重定向精确校验、PKCE、客户端认证编码、错误响应、状态/nonce、重放防护、密钥轮换等协议安全责任，P0 风险过高。
- 直接套用 Keycloak/Zitadel 等现成 IdP 不符合自建平台目标，不采用。

`oidc-provider` 当前 v9 文档确认支持：Authorization Code / PKCE（默认对公共客户端强制）、`client_secret_basic` / `client_secret_post` / `none`、自定义路由、自定义登录交互、PostgreSQL 自定义 adapter、JWT Access Token（通过 Resource Server 配置）、关闭 refresh token、Session/Grant 模型与事件。实现前仍需通过第 14 节的纵向切片验证关键组合。

## 5. 与已确认需求的实现衔接（已确认）

需求基线确认后发现两处与 `oidc-provider` 默认行为的差异，以下处理已随设计评审确认：

1. **Access Token 用 JWT + UserInfo**：库内置 `features.userinfo` 只接受不透明 Access Token。为满足“ID Token 与 Access Token 均为 RS256 JWT”，设计关闭内置 UserInfo，通过 `features.resourceIndicators` 配置默认资源使令牌端点签发 JWT Access Token，并由平台自建 `/userinfo` 端点（见 6.4）。这保留已确认的 JWT 要求，但需在实现前验证 discovery 扩展、JWT Access Token 签发和标准客户端互操作。
2. **客户端 secret 存储与轮换（已确认）**：库的 `Client.compareClientSecret` 直接比较明文 secret，无法只提供哈希完成认证。因此：
   - secret 落库采用 **AES-256-GCM 密文**（主密钥由 `APP_MASTER_KEY` 派生），不保存明文；需求 v1.1 的 C-02 已同步为“受主密钥保护的密文”。
   - P0 每个机密客户端仅保留一个 active secret；轮换时新 secret 立即生效、旧 secret 立即失效，需要与业务应用协调同时切换。**双 secret 平滑过渡推迟到 P1**（需求 v1.1 已同步）。

除以上两点外，其余设计遵循需求基线。`email_verified` 在 P0 无邮箱验证流程，默认 `false`，管理员创建账号不自动视为已验证；`groups` 与自定义声明 P1 才返回。

## 6. OIDC / 认证行为设计

### 6.1 端点清单

| 端点 | 路径 | 说明 |
|---|---|---|
| Discovery | `GET /.well-known/openid-configuration` | 仅声明 P0 启用的能力 |
| JWKS | `GET /.well-known/jwks.json` | 当前与轮换期内的公钥 |
| Authorization | `GET/POST /oauth2/authorize` | 由 `oidc-provider` 处理 |
| Token | `POST /oauth2/token` | 仅 `authorization_code`；`client_secret_basic` / `client_secret_post` / `none` |
| UserInfo | `GET/POST /userinfo` | 平台自建，接受 JWT Bearer Access Token |
| 登录交互 | `GET/POST /interaction/:uid` | 平台自建登录页，调用 `interactionFinished` |
| 管理后台 | `/admin/...` | 独立管理员登录与 Cookie |
| 用户账户页 | `/account/...` | 登录、改密、查看/撤销自己的会话 |
| 激活/重置 | `/activate/:token`、`/reset-password/:token` | 一次性链接 |
| 健康检查 | `/health/live`、`/health/ready` | 存活不查 DB；就绪检查 DB、迁移版本、可用签名密钥 |

Discovery 元数据至少包含：`issuer`、`authorization_endpoint`、`token_endpoint`、`userinfo_endpoint`、`jwks_uri`、`response_types_supported: ["code"]`、`grant_types_supported: ["authorization_code"]`、`code_challenge_methods_supported: ["S256"]`、`id_token_signing_alg_values_supported: ["RS256"]`、`scopes_supported: ["openid","profile","email"]`、`token_endpoint_auth_methods_supported: ["client_secret_basic","client_secret_post","none"]`、`subject_types_supported: ["public"]`。不得声明 refresh、offline_access、end_session、revocation、introspection、device 等 P0 未提供能力。

### 6.2 `oidc-provider` 配置意图

- `routes` 将授权、令牌、JWKS 设为上表路径；Discovery 保持标准路径。
- `adapter` 使用 PostgreSQL 自定义适配器；`clients` 不静态传入，客户端由适配器按 `client_id` 从数据库加载，修改后清理库的客户端缓存。
- `responseTypes: ['code']`，客户端 `grant_types: ['authorization_code']`，`issueRefreshToken` 恒返回 `false`。
- 显式关闭 P1/P2 特性：built-in UserInfo、RP-Initiated Logout、Token 撤销/自省、动态注册/注册管理、设备流、`client_credentials`、Backchannel Logout、`devInteractions`、PAR/JAR/JARM、DPoP、mTLS、RAR、CIBA 等未启用项。
- `clientAuthMethods` 仅允许 `client_secret_basic`、`client_secret_post`、`none`；每个客户端只登记一种方法（Web 默认 `client_secret_basic`，公共客户端固定 `none`）。
- PKCE：公共客户端缺少 `code_challenge` 时拒绝（库默认策略已覆盖），只接受 `S256`；若库未原生拒绝 `plain`，在授权入口增加策略检查。机密客户端可选 PKCE。
- 交互策略只保留登录提示，不启用同意页；`prompt=none` 等标准行为由库处理。
- `conformIdTokenClaims: false`，让 ID Token 按 scope 包含 `name`、`email`、`email_verified` 等声明，与 UserInfo 保持一致；`clientDefaults.require_auth_time = true`。
- `ttl` 使用动态回调读取系统设置：Access Token 1 小时、ID Token 1 小时、AuthorizationCode 5 分钟、Interaction 10 分钟、Session 由会话账本控制；按客户端可覆盖 Access/ID Token 时长。
- `expiresWithSession` 设为 `true`（P0 无 offline_access），授权码/不透明制品随会话失效；JWT Access Token 的失效由短有效期与 UserInfo 侧校验保证。
- `cookies`：设置独立 `cookies.keys`（由主密钥派生），`cookies.long`/`short` 使用 `httpOnly: true`、`sameSite: 'lax'`、`secure` 由 issuer 协议和测试模式决定；登录结果使用 `remember: false`。
- `jwks` 在启动时加载 active 与轮换期内 retired 私钥，按“新密钥在前”的约定使用首个密钥签名。密钥轮换见 10.5。

### 6.3 登录交互与访问授权

1. 客户端发起 `/oauth2/authorize`；库校验 `client_id`、精确 `redirect_uri`、`response_type=code`、scope、PKCE；需要登录时跳转 `/interaction/:uid`。
2. 平台渲染登录页，显示应用名与 CSRF 令牌；提交后按规范化邮箱查找用户，校验 Argon2id 密码、用户状态、失败次数/锁定与来源 IP 限速。
3. 登录成功后、调用 `interactionFinished` 前检查用户对当前客户端是否具备访问授权：
   - 检查账号有效且未被锁定/禁用/删除。
   - 访问授权满足以下任一：`all` 分配、用户直接分配、用户所属分组被分配；否则在 IdP 呈现“无访问权限”页面，不签发授权码、不跳回 callback。
4. 具备访问权限时，以 `{ login: { accountId: user.id, acr: 'pwd', amr: ['pwd'], remember: false } }` 完成交互；平台 `user_sessions` 账本在 provider `session.saved` 时记录会话，更新最近活动时间。
5. 已有平台会话且满足时间策略、账号有效、具备访问授权时，授权端点直接签发一次性授权码；否则重新进入登录。
6. 授权码重放、参数不匹配、过期由 `oidc-provider` 拒绝；平台审计授权成功/失败（不含授权码）。

登录页、激活页、重置页统一使用服务端渲染模板、CSRF 校验和独立限速；错误提示统一为不泄露账号是否存在的通用文案。

### 6.4 自建 UserInfo 与 JWT Access Token

- 通过 `features.resourceIndicators` 定义唯一默认资源（固定标识，如 `${issuer}/resources/userinfo`），`defaultResource` 始终返回它，`getResourceServerInfo` 只接受该资源并返回 `accessTokenFormat: 'jwt'`、`jwt.sign.alg: 'RS256'`、`accessTokenTTL`（按客户端/全局），资源允许 scope 为 `openid profile email`；`useGrantedResource` 返回 `true`。拒绝客户端传入其他 `resource`（`invalid_target`）。
- 生成的 JWT Access Token claims：`iss`、`sub`、`aud`（使用客户端 `client_id`）、`exp`、`iat`、`jti`、`scope`、`client_id`、`sid`（当前平台会话 uid，通过库的额外声明/格式化钩子写入并在测试中断言）。令牌响应不包含 `refresh_token`。
- 自建 `/userinfo`：
  - 只从 `Authorization: Bearer` 读取令牌，不接受 URL query 传 token；支持 GET/POST。
  - 使用 `jose` 按当前及轮换期公钥校验签名、`iss`、`exp`、`aud`/`client_id` 与 `scope` 含 `openid`。
  - 查询用户并要求状态为启用；要求令牌携带 `sid` 且 `user_sessions` 账本对应会话有效（缺失或无效返回 401），确保禁用/撤销后 UserInfo 立即返回 401。
  - 按 scope 返回与 ID Token 一致的声明（`sub` 必有，`profile` 给 `name`，`email` 给 `email`/`email_verified`），响应 `Cache-Control: no-store`，错误使用标准 `WWW-Authenticate: Bearer error="invalid_token"`。
  - 对公共客户端开放基于已登记 redirect URI 的精确 Origin CORS（`GET/POST`、`Authorization`、`Content-Type`），不带凭证；Discovery/JWKS 允许任意来源 GET。
- Discovery 需扩展补齐 `userinfo_endpoint`（内置 UserInfo 已关闭）；实施前先验证扩展字段生效及至少一种标准客户端库能正常调用该端点。

### 6.5 初始管理员与管理员认证

- 初始化命令（如 `npm run admin:init`）：校验环境与数据库可用；若已存在超级管理员则拒绝重复初始化；创建待激活超级管理员并输出一次性激活 URL（仅显示一次、默认 24 小时有效）；确保至少存在一把可用签名密钥与默认系统设置。
- 管理员通过 `/admin/login` 独立入口登录，管理员账户表与终端用户表分离；管理员会话独立 Cookie、独立会话表，空闲 30 分钟 / 绝对 8 小时。
- `/admin/admins` 允许超级管理员创建其他超级管理员（生成一次性激活链接）、禁用/启用、重置密码；禁止禁用或删除最后一个有效超级管理员。
- 管理员登录后可在 `/admin/account` 修改自己的密码；密码变更或重置后撤销该管理员的全部会话。
- 高风险操作（删除用户、轮换签名密钥、创建管理员、轮换客户端 secret）必须先展示确认页再执行，并记录审计。

## 7. 技术栈与工程结构

- 运行时：Node.js LTS（>= 22），ESM，TypeScript 严格模式。
- Web：Fastify 5 + `@fastify/middie` 挂载 `oidc-provider` callback；`@fastify/cookie`、`@fastify/formbody`、`@fastify/static`、`@fastify/helmet`、`@fastify/view`（ETA 模板）；页面使用少量原生 JS，无前端打包步骤。
- OIDC：`oidc-provider`（锁定精确版本，提交 lockfile）+ `@types/oidc-provider`；自定义 JWT 校验使用 `jose`。
- 数据：`pg` + 参数化 SQL（按领域模块封装查询，不引入 ORM）；SQL 迁移文件放在 `migrations/`，使用版本表；适配器的原子操作直接使用参数化 SQL（实施细化，2026-12-20，其余审定内容不变）。
- 安全：`@node-rs/argon2`（Argon2id）、Node `crypto`（AES-256-GCM、随机数、HKDF、SHA-256）、`zod` 用于输入/配置校验。
- 日志：Fastify 内置 pino，结构化 JSON，带 request id 与脱敏配置。
- 测试：Vitest；协议测试使用 `openid-client`；浏览器流程使用 Playwright。
- 代码结构：

```text
src/
  server.ts          # 进程启动、信号处理、优雅停机
  app.ts             # Fastify 实例、插件、路由挂载
  config.ts          # 环境变量校验与派生配置
  db/                # 连接池、schema、事务辅助、oidc 适配器用 SQL
  modules/
    accounts/        # 用户、密码、锁定、激活/重置令牌、账户页
    admins/          # 管理员、管理员会话、初始化
    clients/         # 客户端登记、secret 加密/轮换、访问分配
    groups/          # 分组与成员
    sessions/        # 用户会话账本、管理员会话、撤销逻辑
    audit/           # 审计写入、查询、脱敏
    keys/            # 签名密钥、主密钥派生、轮换
    settings/        # 系统设置与缓存
    oidc/            # provider 配置、interaction、claims、userinfo、adapter
    web/             # 登录/账户/激活/错误页面路由与表单
    admin/           # 管理控制台路由、表单、确认页
  cli/               # admin:init 等运维命令
  templates/         # ETA 模板
  public/            # CSS/少量 JS
migrations/          # 版本化 SQL 迁移
tests/               # unit / integration / protocol / security / e2e
scripts/             # 备份、恢复、初始化辅助
Dockerfile
compose.yaml
.env.example
```

模块边界：路由层只做参数校验和页面/JSON 响应；业务规则（访问授权、会话撤销、密钥、审计）在模块服务中；`oidc-provider` 只通过 `modules/oidc` 接入，其他模块不直接依赖库的内部模型。P1 加管理 REST API 时复用同一批服务，不复制规则。

## 8. 数据模型

所有主键使用应用生成的 UUID；时间字段使用 `timestamptz`；数据库约束承担唯一性与部分唯一约束。为预留组织维度，`users`、`admin_users`、`groups`、`clients`、`application_assignments`、`client_secrets`、`user_sessions`、`portal_sessions`、`admin_sessions`、`audit_events` 增加 `organization_id text NOT NULL DEFAULT 'default'`；P0 所有记录使用常量 `'default'`，唯一性约束保持全局，多租户阶段再改为按组织隔离。

### 8.1 用户与凭证

- `users`：`id`（UUID，同时作为不可变 `sub`）、`email`、`email_normalized`（唯一，仅未删除用户）、`email_verified`（P0 恒 false）、`display_name`、`status`（`pending_activation` / `active` / `disabled` / `locked`）、`password_hash`、`password_changed_at`、`failed_login_count`、`locked_until`、`last_login_at`、`created_at`、`updated_at`、`deleted_at`（软删除）。
- `one_time_tokens`：`id`、`subject_type`（`user` / `admin`）、`subject_id`、`purpose`（`user_activation` / `user_password_reset` / `admin_activation` / `admin_password_reset`）、`token_hash`（SHA-256 唯一）、`expires_at`、`consumed_at`、`created_by_admin_id`、`created_at`。生成新链接时使同一主体同一用途的旧未消费令牌失效。
- `login_failures`：记录失败尝试（登录标识摘要、IP、时间），用于账号/IP 滑动窗口限速；定期清理过期记录；审计日志单独记录事件。
- `admin_users`：`id`、`email`、`email_normalized` 唯一、`password_hash`、`status`（`pending_activation` / `active` / `disabled`）、`failed_login_count`、`locked_until`、`last_login_at`、时间戳。P0 只允许超级管理员角色，角色列预留但只写 `super_admin`。

### 8.2 会话

- `user_sessions`：平台 SSO 会话账本。`id`、`user_id`、`provider_uid`（`oidc-provider` Session uid，唯一）、`created_at`、`last_seen_at`、`absolute_expires_at`、`revoked_at`、`revoke_reason`、`ip`、`user_agent`。有效性 = 未撤销且当前时间 < `absolute_expires_at` 且当前时间 - `last_seen_at` < 空闲超时。会话在首次 `session.saved` 时创建账本记录（固定创建时间与绝对过期），后续授权成功刷新 `last_seen_at`；`oidc-provider` 的 `ttl.Session` 返回绝对剩余时长，后台任务按账本定期清理空闲/绝对过期会话并删除对应 `oidc_models` 记录。撤销用户全部会话时同时删除该用户的 Session、Grant、授权码等 `oidc_models` 记录。
- `admin_sessions`：`id`、`admin_id`、`token_hash` 唯一、`created_at`、`last_seen_at`、`expires_at`、`revoked_at`、`ip`、`user_agent`。Cookie 保存原始随机会话令牌；空闲 30 分钟、绝对 8 小时。
- `portal_sessions`：终端用户自助账户页的独立会话。`id`、`user_id`、`token_hash` 唯一、`created_at`、`last_seen_at`、`expires_at`、`revoked_at`、`ip`、`user_agent`。Cookie 独立于 `oidc-provider` 的 SSO Cookie（`Path=/account`），空闲 30 分钟、绝对 8 小时；仅用于 `/account` 的改密、查看/撤销自己的平台 SSO 会话与退出自助门户，不参与 OIDC 授权会话（`oidc-provider` v9 不提供外部创建 SSO 会话的稳定公开 API）。

### 8.3 分组、客户端与授权

- `groups`：`id`、`name` 唯一、`description`、`created_at`、`updated_at`。
- `group_members`：`group_id`、`user_id`、`created_at`，复合主键。
- `clients`：`id`、`client_id`（随机生成、唯一）、`name`、`description`、`client_type`（`web` / `spa` / `native`）、`token_endpoint_auth_method`（`client_secret_basic` / `client_secret_post` / `none`）、`redirect_uris`（JSONB 字符串数组，精确登记）、`allowed_scopes`（只允许 `openid`、`profile`、`email` 的子集且必须含 `openid`）、`access_token_ttl_seconds`（可空，空则用全局）、`id_token_ttl_seconds`（可空）、`status`（`active` / `disabled`）、`created_by_admin_id`、时间戳。P0 不启用 `post_logout_redirect_uris`、refresh、设备流等字段/能力；UI 可提示 P1 支持。
- `client_secrets`：`id`、`client_id`（FK）、`secret_ciphertext`（bytea，AES-256-GCM 密文，含 nonce/tag 封装）、`fingerprint`（SHA-256 前若干字节用于审计展示）、`status`（`active` / `revoked`）、`created_at`、`revoked_at`。同一客户端只允许一个 active（部分唯一索引）；原始 secret 只在创建/轮换响应中展示一次。
- `application_assignments`：`id`、`client_id`、`subject_type`（`all` / `group` / `user`）、`subject_id`（`all` 时为空字符串，其余为对应 UUID）、`created_at`、`created_by_admin_id`；唯一约束 `(client_id, subject_type, subject_id)`。默认无记录 = 无任何用户可访问。
- 客户端加载适配：从 `clients` + active secret（解密）+ 启用的 scopes 构造 `oidc-provider` 要求的元数据。`web` → `application_type: 'web'`，公共客户端 → `application_type` 按 `spa`/`native` 映射、`token_endpoint_auth_method: 'none'`；所有客户端 `grant_types: ['authorization_code']`、`response_types: ['code']`。

### 8.4 OIDC 持久化与密钥

- `oidc_models`：`oidc-provider` 自定义适配器表。`model`（库的模型名，如 Session/Grant/AuthorizationCode/Interaction/ReplayDetection）、`id_hash`（对库传入 id 做 SHA-256）、`payload`（JSONB，库负载）、`grant_id`、`uid`、`user_code`、`account_id`、`expires_at`、`consumed_at`、`created_at`；主键 `(model, id_hash)` 并建立 `(model, grant_id)`、`(model, uid)`、`(model, account_id)`、`expires_at` 索引。
  - `find`/`destroy`/等操作统一用 `id_hash` 查找/更新；`upsert` 写入摘要与过期时间；`consume` 用 `UPDATE ... WHERE consumed_at IS NULL RETURNING` 原子消费，失败抛错；`ReplayDetection` 用唯一约束/`ON CONFLICT DO NOTHING` 实现原子 insert-if-absent；`revokeByGrantId` 按 `grant_id` 删除关联记录。
  - 过期记录由应用后台定时任务清理（如每 10 分钟），不依赖内存缓存。
- `signing_keys`：`id`、`kid` 唯一、`alg`（固定 `RS256`）、`public_jwk`（JSONB）、`private_key_ciphertext`（bytea，AES-256-GCM 加密的 PKCS#8/私钥 JWK）、`status`（`active` / `next` / `retired` / `revoked`）、`created_at`、`activated_at`、`retired_at`、`not_after`。仅一把 `active`（部分唯一索引）；JWKS 返回 active + 未过期 retired 公钥。
- 主密钥：`APP_MASTER_KEY` 为 32 字节随机值的 base64url，环境变量注入；启动时校验存在且长度正确，否则 fail-fast。使用 HKDF-SHA256 按用途派生：
  - `encryption`：AES-256-GCM 加密客户端 secret 和签名私钥；密文格式含版本、nonce、ciphertext、tag。
  - `cookie-signing`：provider 与平台 Cookie 的签名密钥（KeyGrip）。
  - `token-pepper`：激活/重置令牌等摘要计算（如需要）。
- `system_settings`：单行 JSONB 或键值表，迁移写入默认值；至少保存密码最小长度、登录失败阈值/锁定时长、会话空闲/绝对超时、Access/ID Token 默认 TTL、授权码 TTL、签名密钥轮换公钥保留时长（默认 24 小时）。更新后清除进程内缓存并写审计。
- `audit_events`：`id`（bigserial）、`occurred_at`、`event_type`、`result`（`success` / `failure` / `denied`）、`actor_type`（`user` / `admin` / `system` / `anonymous`）、`actor_id`、`target_type`、`target_id`、`client_id`、`ip`、`user_agent`、`request_id`、`metadata`（JSONB，脱敏后）。禁止应用层更新/删除；数据库 trigger 拒绝对该表的 UPDATE/DELETE，保证只追加。

## 9. 关键流程

### 9.1 用户激活与密码重置（无邮件）

1. 管理员创建用户（邮箱、显示名）或对已有用户点击“重置密码”；服务端生成 32 字节随机令牌，保存 SHA-256 摘要，有效期 24 小时（激活）或 1 小时（重置），并在管理页一次性展示完整链接。
2. 用户打开 `/activate/:token` 或 `/reset-password/:token`：校验摘要、用途、未消费、未过期；激活页要求设置密码（满足密码策略）后把用户置为 `active`、`email_verified` 保持 false；重置页设置新密码并撤销该用户全部会话。
3. 令牌消费用原子更新（`consumed_at IS NULL`）；重复使用或过期显示统一错误页。

### 9.2 用户登录与 OIDC 授权

遵循 6.3。登录成功后写审计（成功/失败、IP、UA、客户端、用户标识，不含密码）。授权码由 provider 生成并一次性消费；授权失败/重放记审计。

### 9.3 禁用/删除用户或撤销会话

- 管理员禁用、删除用户或重置密码后：在事务内更新用户状态/时间戳、写入审计；随后撤销 `user_sessions` 中该用户未撤销会话，并直接通过适配器事务删除 `oidc_models` 中该用户关联的 Session/Grant/AuthorizationCode/Interaction 等记录。P0 为单实例，provider 不依赖内存中的唯一会话状态，因此数据库级撤销在后续请求立即生效。
- 用户在 `/account` 撤销自己的会话：同样销毁 provider Session，写审计。
- 已签发的 JWT Access Token 在过期前仍可能被业务应用离线验证通过；UserInfo 会因用户禁用/会话撤销立即拒绝。部署与接入文档必须说明这一 1 小时（可配置）的失效窗口。

### 9.4 管理会话

`/admin/sessions` 支持按用户邮箱/会话状态检索当前活跃会话（来自 `user_sessions`，可按需显示 IP/UA/最近活动/绝对过期），提供单个会话撤销与“撤销该用户全部会话”。每次撤销都写审计。

### 9.5 管理员初始化与签名密钥轮换

- 初始化与首个管理员见 6.5。
- 签名密钥轮换：
  1. 管理员在 `/admin/keys` 生成新 RSA 密钥（默认 2048 位或 3072 位，RS256），状态为 `next`；原 active 暂不变。
  2. 应用部署步骤执行服务重启（单实例受控上线允许短暂重启；或后续用进程内重建 provider 实现热加载，P0 不要求）。启动时若存在 `next` 密钥，则将其提升为 `active`，原 active 标记为 `retired` 并设置 `not_after = now + 保留时长`（默认 24 小时）。
  3. 重启后 provider 的 JWKS 同时包含新 active 与未过期 retired 公钥，签名使用新 active 密钥；旧令牌可在有效期内由旧公钥验证。
  4. 过期后的 retired 密钥由清理任务标记 `revoked` 并从 JWKS 移除；管理页不提供私钥导出。

## 10. 安全设计

### 10.1 密码、令牌与限速

- 密码策略：默认最小 12 字符、最大 128 字符；允许空白以外的任意字符，不做死板组合规则；前后端一致校验；密码只以 Argon2id 哈希保存（建议参数：memory 19 MiB、iterations 2、parallelism 1，可随设置调整并记录参数于哈希串）。
- 登录失败：按账号连续失败 5 次锁定 15 分钟；按 IP 15 分钟内失败 20 次返回 429 + `Retry-After`；默认值存系统设置。未知邮箱执行一次 dummy Argon2 校验，统一错误文案与相似耗时。
- 所有随机标识/令牌使用 `crypto.randomBytes`（至少 256 位）；激活/重置令牌只存摘要；授权码/会话等由 provider 生成并经适配器摘要存储。
- 客户端 secret：创建/轮换时生成 256 位随机值并仅在页面显示一次；数据库存密文；展示页加 `Cache-Control: no-store`、禁止缓存；审计只记录 fingerprint。
- 认证失败、锁定、Token 端点错误、非法 redirect URI 等都写审计或结构化日志（脱敏）。

### 10.2 会话与 Cookie

- 用户 SSO 会话：provider 会话 Cookie 使用库签名 Cookie，`HttpOnly`、`SameSite=Lax`，HTTPS 下 `Secure`；空闲 30 分钟/绝对 8 小时，`remember: false`。
- 管理员会话：独立 Cookie（如 `sso_admin_session`，`Path=/admin`），数据库存哈希，空闲 30 分钟/绝对 8 小时；CSRF 使用会话绑定随机令牌（同步器模式）并校验 Origin/Referer。
- 登录/激活/重置/账户表单全部带 CSRF 保护；一次性令牌使用后立即失效；表单 POST 不允许 GET 执行状态变更。
- 管理后台与终端用户入口分离；终端用户 Cookie 在 `/admin` 不生效，管理员 Cookie 也不能用于 OIDC 授权会话。

### 10.3 HTTP 安全与测试模式

- `ISSUER` 必须是绝对 URL，启动时去除尾部斜杠；默认要求 `https://`。仅当显式设置 `ALLOW_INSECURE_HTTP=true` 时允许 `http://`，启动日志打印醒目警告，仅用于受控内网测试；测试模式不改变其他认证逻辑。
- 反向代理：仅信任 `TRUSTED_PROXIES` 配置的代理来源的 `X-Forwarded-Proto/Host/For`；`ISSUER` 始终来自配置，不信任请求 Host。
- 安全响应头：HSTS（仅 HTTPS）、CSP（`default-src 'self'`，页面脚本仅外部少量文件）、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`（登录/激活页）、`frame-ancestors 'none'`；登录/激活页禁止被嵌入。
- 错误页与错误 JSON 不包含堆栈、SQL、内部路径、secret 值；全局错误处理器负责统一格式。

### 10.4 审计与日志

- 记录 L-01 所列关键事件：登录成功/失败、退出/会话撤销、密码修改/重置、账号创建/激活/禁用/删除/解锁、分组/应用/授权变更、客户端 secret 变更、管理员操作（创建/禁用/重置）、签名密钥轮换、授权成功/失败、授权码消费失败/重放、令牌签发失败。P0 无 MFA/令牌撤销端点事件。
- 审计元数据只写业务标识（如 email 掩码、client_id、target id），字段白名单；不写密码、secret、token、授权码、Cookie、请求体原文。
- 应用日志通过 pino redact 配置屏蔽 `password`、`client_secret`、`authorization`、`cookie`、`set-cookie`、`access_token`、`id_token`、`code` 等字段；访问日志不记录 query 中的一次性 token（路由日志脱敏）。
- 审计页只读、支持按时间/事件/操作者/结果/客户端筛选与详情查看；导出留 P1。审计表数据库 trigger 禁止 UPDATE/DELETE。

## 11. 管理控制台与页面清单

服务端渲染页面，统一布局与中文界面（P0 不做多语言）。所有变更操作 POST + CSRF + 二次确认页（高风险）+ 审计。

- 登录与激活：`/admin/login`、`/admin/activate/:token`
- 用户：`/admin/users`（搜索/状态筛选/分页）、新建、详情、编辑、禁用/启用、删除、重置密码链接、生成激活链接、撤销全部会话、查看所属分组/可访问应用
- 分组：`/admin/groups` 列表、创建/编辑/删除、成员增减
- 客户端：`/admin/clients` 列表、创建/编辑/禁用、redirect URI 管理、scope 配置、访问分配（全员/分组/用户）、secret 生成/轮换
- 会话：`/admin/sessions` 活跃会话检索与撤销
- 审计：`/admin/audit` 检索与详情
- 设置：`/admin/settings` 密码策略、登录限速/锁定、会话时长、Token/授权码时长
- 密钥：`/admin/keys` 列表、生成新密钥（提示重启生效）、状态查看
- 管理员：`/admin/admins` 列表、创建超级管理员、禁用/启用、重置密码；`/admin/account` 修改本人密码
- 用户账户页：`/account/login`、`/account`（查看资料、修改密码、列出并撤销自己的平台 SSO 会话、退出自助门户）、`/activate/:token`、`/reset-password/:token`

终端用户通过 `/account/login` 使用相同的邮箱密码校验与限速建立独立的自助门户会话（`portal_sessions`，Cookie `Path=/account`），不参与 OIDC 授权会话；撤销自己的平台 SSO 会话通过删除对应 `user_sessions` 与 `oidc_models` 完成。修改密码后撤销该用户的全部平台 SSO 会话和其他门户会话。

## 12. 配置与部署

### 12.1 环境变量（`.env.example` 只放占位与说明）

| 变量 | 必填 | 说明 |
|---|---|---|
| `NODE_ENV` | 否 | `production` / `development` / `test` |
| `HOST` | 否 | 监听地址，容器内默认 `0.0.0.0` |
| `PORT` | 否 | 默认 `8080` |
| `ISSUER` | 是 | 外部访问基地址，如 `https://idp.example.internal`；HTTP 仅测试模式允许 |
| `ALLOW_INSECURE_HTTP` | 否 | 默认 `false`；仅受控内网测试设为 `true` |
| `TRUSTED_PROXIES` | 否 | 可信反向代理 IP/CIDR 列表；为空则不信任转发头 |
| `DATABASE_URL` | 是 | PostgreSQL 连接串 |
| `APP_MASTER_KEY` | 是 | 32 字节 base64url 主密钥；丢失将无法解密签名私钥/客户端 secret |
| `LOG_LEVEL` | 否 | 默认 `info` |
| `BACKUP_DIR` | 否 | 备份脚本输出目录（默认容器外挂路径） |

不提供默认管理员密码、默认客户端 secret、内置签名私钥或真实 `.env`。启动时校验必填项、URL 格式、主密钥长度、数据库连通性、迁移版本与可用 active 签名密钥；失败即退出并输出明确原因（不泄露敏感值）。

### 12.2 容器与迁移

- `Dockerfile`：多阶段构建（依赖安装 → TypeScript 编译 → 运行时镜像）；非 root 用户运行；只复制 `dist/`、生产依赖、模板、静态资源和迁移；`HEALTHCHECK` 调用 `/health/ready`。
- `compose.yaml`：`app` + `postgres` 两个服务；PostgreSQL 数据卷；环境变量从本地 `.env` 读取（不提交）；app 启动前通过一次性迁移命令或入口脚本执行 `npm run db:migrate`（带 PostgreSQL advisory lock，可重复执行），然后启动服务；配置 `restart: unless-stopped`。P0 不包含反向代理/证书自动化；部署文档提供 Nginx/Caddy 的 TLS 终止与可信代理配置示例。
- 启动/停机：处理 SIGINT/SIGTERM，停止接收新请求、等待进行中请求完成、关闭数据库连接池、停止定时清理任务；超时强制退出。
- 数据库迁移向后兼容一版；升级前备份，失败按迁移回滚脚本/备份恢复文档处理。

### 12.3 备份与恢复

- `scripts/backup.sh`：`pg_dump -Fc` 输出带时间戳文件，校验非空与可读取；打印生成路径。`scripts/restore.sh`：在已确认目标数据库后使用 `pg_restore --clean --if-exists`（需显式参数防误操作）。
- 运维文档说明：`APP_MASTER_KEY` 必须与数据库备份分开保管并单独备份；恢复数据库但丢失主密钥会导致签名私钥/客户端 secret 不可用，需要重新生成密钥和 secret。
- P0 在部署文档提供手工/定时任务示例，不承诺 RPO/RTO。

### 12.4 首次安装步骤

1. 准备 `.env`（`ISSUER`、`DATABASE_URL`、`APP_MASTER_KEY` 等）并启动 PostgreSQL。
2. 执行 `npm run db:migrate`。
3. 执行 `npm run admin:init`，记录输出的首次管理员激活 URL（只显示一次）。
4. 启动应用；浏览器打开激活 URL 设置密码并登录 `/admin`。
5. 在管理台创建客户端与用户，执行登录联调。

## 13. 测试与验收策略

- 单元测试：密码哈希/校验/策略、令牌生成与摘要、AES-GCM 封装、规范化邮箱、访问授权评估、会话超时计算、设置更新、CSRF、日志/审计脱敏。
- 适配器集成测试（真实 PostgreSQL）：upsert/find/consume 原子性、并发重复消费仅一次成功、ReplayDetection 原子插入、revokeByGrantId、过期清理、JSONB 索引。
- 协议集成测试（`openid-client` 作为测试 RP）：Discovery、JWKS、机密客户端（basic/post）× PKCE 可选、公共客户端强制 S256 PKCE、ID Token 校验（签名/iss/aud/exp/nonce/auth_time）、JWT Access Token 与 UserInfo、错误场景（错误 secret、未登记 redirect URI、错误 code_verifier、code 重放/过期、未授权用户、禁用/锁定用户、scope 超范围、非法 resource、refresh_token 不签发、`offline_access` 被拒、未启用端点 404）。
- 负向与安全测试：开放重定向、CSRF、XSS 输出转义、会话固定、登录限速与锁定、账号枚举、UserInfo 拒绝禁用用户、管理员越权、审计不可篡改（trigger）、日志脱敏断言、安全响应头、HTTP 测试模式仅显式开启。
- 浏览器 E2E（Playwright）：管理员初始化激活 → 登录 → 创建客户端/分组/用户 → 用户激活 → OIDC 登录回跳 → 未授权访问提示 → 撤销会话/禁用用户 → 审计查询。
- 持久化/重启测试：登录后重启应用容器，会话仍有效且可继续授权；管理员会话可按策略保留。
- 互操作验收：仓库内提供 Node `openid-client` 协议测试；另提供 Python（Authlib）或 Java 客户端验收脚本/说明，满足至少两种语言/框架的客户端登录、ID Token 校验与 UserInfo 调用。
- 备份恢复测试：备份→删除/重建测试数据库→恢复→应用健康检查通过、用户可登录、密钥可用。
- 依赖与构建检查：TypeScript 类型检查、lint、`npm audit`（不忽略高危问题）。

### 14. 实施前必须跑通的纵向切片

开始大规模开发前，先用最小实现验证以下 `oidc-provider` 组合；任一项不通过需要回到设计评审而不是绕过：

1. 自定义路由 + 关闭 P1 特性后的 Discovery 元数据是否只声明 P0 能力。
2. `features.userinfo` 关闭后，利用 `resourceIndicators` 默认资源签发 RS256 JWT Access Token；Discovery 扩展 `userinfo_endpoint` 生效。
3. 自建 `/userinfo` 能用该 JWT 校验并返回 claims；`openid-client` 完整走通登录、Token、UserInfo。
4. 自定义 interaction 登录页完成 `interactionFinished`；不出现同意页；公共客户端强制 S256 PKCE 生效。
5. 自定义 PostgreSQL adapter 持久化 Session/AuthorizationCode/Grant/Interaction/ReplayDetection，重启后会话与授权码行为符合预期。
6. 会话账本可按空闲/绝对超时过期，后台清理任务删除过期账本与 `oidc_models` 记录；管理员撤销与用户自助撤销在删除数据库记录后，后续授权请求必须重新登录。`interactions` 自定义登录页可正常完成登录且不出现同意页；`/account` 自助门户使用独立 Cookie 会话。
7. 管理员生成新签名密钥后按重启流程生效，JWKS 同时发布新旧公钥，旧 ID Token 仍可验证。

## 15. 主要风险与应对

| 风险 | 影响 | 应对 |
|---|---|---|
| `oidc-provider` 版本差异或未验证组合与文档不一致 | 协议行为不符合设计 | 锁定精确版本；先完成第 14 节纵向切片并保留测试；必要时在库 API 范围内调整，重大问题回设计评审 |
| 自建 JWT UserInfo 的校验遗漏 | 令牌被错误接受/拒绝 | 统一使用 `jose` 严格校验；覆盖签名、`iss`、`exp`、scope、用户状态、会话；补负向测试 |
| 主密钥丢失或与备份一起泄露 | 解密失败或密钥全部泄露 | 启动 fail-fast；文档要求主密钥与数据库备份分离保管；不提供私钥导出 |
| P0 无 MFA、HTTP 内网测试模式 | 受控网络内账号风险 | 限制网络暴露面与管理员入口；测试模式显式开关并警告；不用于正式生产 |
| JWT Access Token 无法即时撤销 | 禁用用户后业务侧短期仍可离线验证令牌 | 1 小时短 TTL；UserInfo 即时校验；接入文档明确失效窗口 |
| 单实例重启/密钥轮换窗口 | 短暂不可用 | 受控上线可接受；备份与操作手册降低风险；多实例高可用列 P2 |

## 16. 已确认的需求调整

以下调整在 2026-12-20 设计评审中确认，并已同步到 `docs/需求文档.md` v1.1：

1. 客户端 secret 存储：数据库保存受主密钥保护的 AES-256-GCM 密文（不保存明文）；需求 C-02/K-03 已同步修改。
2. 客户端 secret 双 secret 平滑过渡：P0 为单 active secret、轮换立即失效；双 secret 过渡推迟到 P1。
