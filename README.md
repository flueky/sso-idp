# sso-idp

通用身份提供方（IdP）与单点登录平台，独立部署，面向多个业务系统提供统一的 OIDC / OAuth 2.0 登录与身份认证接入能力。P0 提供邮箱密码登录、用户/分组/客户端/访问授权/会话/审计/签名密钥管理，以及标准 OIDC Authorization Code + PKCE。

## 文档入口

- 需求基线：[docs/需求文档.md](docs/需求文档.md)
- 技术设计：[docs/superpowers/specs/2026-12-20-sso-idp-design.md](docs/superpowers/specs/2026-12-20-sso-idp-design.md)
- 实施计划：[docs/superpowers/plans/2026-12-20-sso-idp-p0.md](docs/superpowers/plans/2026-12-20-sso-idp-p0.md)
- 运行维护手册：[docs/运行维护.md](docs/运行维护.md)（安装、配置、备份恢复、密钥轮换、故障处理）
- 协作规则与知识记录：[AGENTS.md](AGENTS.md) 与 `cairn/`

## 快速开始

请先阅读[运行维护手册](docs/运行维护.md)。简要顺序：复制 `.env.example` 为 `.env` 并填写 `ISSUER`、`DATABASE_URL`、`APP_MASTER_KEY` → 启动 PostgreSQL → `npm run db:migrate` → `npm run admin:init` 并通过一次性激活链接设置首位管理员密码 → 启动服务。注意 `DATABASE_URL` 的取值取决于执行位置：容器内服务使用 compose 网络内的 `postgres:5432`（或外部库地址），宿主机上运行的 CLI 必须使用宿主机可达地址（如叠加 `compose.db-port.yaml` 后的 `127.0.0.1:<POSTGRES_PORT>`）；容器部署使用 `docker compose up -d`（会先执行迁移再启动服务），生产环境必须终止 TLS 并配置可信代理。

P0 为单实例部署，不提供高可用；暂不包含 MFA、refresh token、SMTP、自助注册等能力。

## 验收脚本

- 浏览器 E2E（需先启动测试库 `docker compose -f compose.test.yaml up -d`，并安装 Chromium：`npx playwright install chromium`）：
  `TEST_DATABASE_URL=postgres://sso:sso@127.0.0.1:5433/sso_test npm run test:e2e`
  默认由 Playwright webServer 自启本地测试 app；设置 `E2E_BASE_URL` 则复用外部实例。
- Node 跨语言互操作（自启本地测试 app + 测试库，退出码 0 表示通过）：
  `TEST_DATABASE_URL=postgres://sso:sso@127.0.0.1:5433/sso_test npm run test:interop`
- Python 跨语言互操作（针对已运行且已创建 web 客户端与激活用户的实例，不会自启服务）：
  `pip install -r tests/interop/python/requirements.txt`
  `ISSUER=https://idp.example.internal CLIENT_ID=app_xxx CLIENT_SECRET=sec_xxx REDIRECT_URI=https://rp.example/callback USER_EMAIL=user@example.com USER_PASSWORD='...' python tests/interop/python/test_oidc_flow.py`
