# sso-idp

通用身份提供方（IdP）与单点登录平台，独立部署，面向多个业务系统提供统一的 OIDC / OAuth 2.0 登录与身份认证接入能力。P0 提供邮箱密码登录、用户/分组/客户端/访问授权/会话/审计/签名密钥管理，以及标准 OIDC Authorization Code + PKCE。

## 文档入口

- 需求基线：[docs/需求文档.md](docs/需求文档.md)
- 技术设计：[docs/superpowers/specs/2026-12-20-sso-idp-design.md](docs/superpowers/specs/2026-12-20-sso-idp-design.md)
- 实施计划：[docs/superpowers/plans/2026-12-20-sso-idp-p0.md](docs/superpowers/plans/2026-12-20-sso-idp-p0.md)
- 运行维护手册：[docs/运行维护.md](docs/运行维护.md)（安装、配置、备份恢复、密钥轮换、故障处理）
- 协作规则与知识记录：[AGENTS.md](AGENTS.md) 与 `cairn/`

## 快速开始

请先阅读[运行维护手册](docs/运行维护.md)。简要顺序：复制 `.env.example` 为 `.env` 并填写 `ISSUER`、`DATABASE_URL`、`APP_MASTER_KEY` → 启动 PostgreSQL → `npm run db:migrate` → `npm run admin:init` 并通过一次性激活链接设置首位管理员密码 → 启动服务。容器部署使用 `docker compose up -d`（会先执行迁移再启动服务），生产环境必须终止 TLS 并配置可信代理。

P0 为单实例部署，不提供高可用；暂不包含 MFA、refresh token、SMTP、自助注册等能力。
