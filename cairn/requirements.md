---
type: project_topic
status: active
summary: "sso-idp 的产品边界、OIDC 接入模型、P0 需求基线与旧挡板清理结论"
tags: [sso, oidc, requirements]
contains: [decision]
created: "2026-12-20"
updated: "2026-12-20"
related:
  - "docs/需求文档.md"
authoring_mode: ai_generated
---
# 产品定位与需求结论

## 产品定位

- 平台是独立部署的通用 IdP，面向多个业务系统提供统一 OIDC / OAuth 2.0 登录与身份认证，不绑定任何具体业务。
- Agent Web Server / Client 是首个计划接入的业务，但平台的需求、数据模型、接口、验收和代码均不为其定制；后续按普通 OIDC 客户端接入。
- 验收若需要自建 OIDC 客户端，另行立项，不与平台实现耦合。

## 需求基线

- 完整需求与 12 项立项决策见 `docs/需求文档.md`（v1.1，2026-12-20）；后续变更需记录修正说明。
- 技术设计见 `docs/superpowers/specs/2026-12-20-sso-idp-design.md`（v0.2，已批准）；分步实施计划见 `docs/superpowers/plans/2026-12-20-sso-idp-p0.md`（待评审）。
- P0 按“受控上线”定位：面向受控网络和首批业务，不以对外正式生产账号系统为目标。

## 组织与范围

- 首期按“单组织、多应用”设计：一套用户目录、一套管理员体系，同时服务多个接入应用。
- P0 不做多租户或组织隔离；数据模型预留组织维度，多租户列入 P2。

## 用户来源与注册

- P0 仅允许管理员创建或邀请用户，不开放自助注册，也不做企业邮箱域名白名单。
- P0 登录标识仅邮箱；管理员创建用户后通过一次性激活方式让用户设置密码并激活账号；用户名登录、自助注册与邮箱域名限制列入 P1 评估，HR/LDAP/AD 对接列入 P2。

## 管理员与职责边界

- P0 仅设超级管理员，管理员账户与终端用户账户分离，使用独立管理入口；首个管理员通过初始化命令或一次性引导令牌创建，无默认账号密码。
- 应用管理员、审计员与管理员 MFA 列入 P1；受控上线期间需限制管理入口和服务的网络暴露面。
- 平台负责登录认证、用户与分组、应用访问授权及审计；业务角色和业务权限由业务应用自行维护。
- P0 的 ID Token 与 UserInfo 按 `openid`、`profile`、`email` 返回标准声明；`groups` 与自定义声明列入 P1。

## 客户端接入模型

- 服务端 Web 业务作为机密客户端，登记 `client_id`、`client_secret` 和精确匹配的 callback URL（`redirect_uri`）。
- SPA、桌面、移动客户端不能安全保存 secret，作为公共客户端使用 `client_id` + PKCE。
- 浏览器完成登录后，平台通过 callback 回传一次性 `code` 与 `state`（或 `error`），不直接回传用户资料或“登录成功”通知。
- 业务后端用 `code` 和客户端凭证（或 PKCE `code_verifier`）调用令牌端点换取 ID Token 与 Access Token，校验签名、`iss`、`aud`、`exp`、`nonce` 等后才建立自身会话并判定登录成功。
- 用户信息通过 ID Token 与 UserInfo 按 scope 返回；callback URL 不承载用户信息。
- 客户端 secret 以受 `APP_MASTER_KEY` 保护的 AES-256-GCM 密文落库，仅在创建/轮换时明文展示一次。
- P0 每个机密客户端仅保留一个 active secret，轮换后旧 secret 立即失效；双 secret 平滑过渡列入 P1。

## 令牌与会话默认

- ID Token 与 Access Token 均采用 RS256 JWT，Access Token 默认有效期 1 小时；P0 不签发 refresh token，不启用 `offline_access`。
- 授权码一次性使用、默认有效期 5 分钟；平台 SSO 会话默认空闲超时 30 分钟、绝对超时 8 小时，P0 不提供“记住我”；时长均可配置。
- RP-Initiated Logout、令牌撤销/自省、opaque token 与 refresh token 列入 P1。

## 技术栈与部署

- P0 采用 TypeScript / Node.js + PostgreSQL，容器化单实例部署，不要求多实例高可用。
- 用户、客户端、会话、授权码、签名密钥、审计等关键状态持久化到数据库，进程内存不保存唯一状态，为后续水平扩展预留空间。
- 按 10,000 用户、100 个应用、数百并发在线会话作为初始容量设计基线，不作为正式 SLA。
- 提供数据库备份恢复脚本与操作说明，P0 不承诺正式 RPO/RTO；多实例高可用列入 P2。

## 邮件与通知

- P0 不接入 SMTP，平台不发送邮件；邀请激活与密码重置由管理员生成一次性链接并转交用户。
- SMTP 邮件发送、邮箱验证、自助密码找回和邮件模板列入 P1。

## 安全与合规

- 默认强制 HTTPS，允许显式开启仅用于受控内网的测试模式；P0 不单独做等保或合规认证。
- 审计日志追加写入并限制删除，保留期限配置与导出列入 P1。
- 密码、会话、登录失败限速与账号锁定策略在 P0 实现。

## 旧挡板清理

- 2026-12-20：`src/` 由用户删除；平台不保留 `/sso/userinfo` 固定账号接口和共享密钥兼容要求。
- 移除旧挡板的 `package.json`、`.env`、Agent 专用 `README.md` 说明，并清除需求文档和路线图中的旧实现表述。
- 平台对外只提供通用 OIDC / OAuth 2.0 协议端点，业务系统不能依赖平台数据库或私有鉴权接口。
