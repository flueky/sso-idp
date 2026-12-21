# sso-idp 路线图

**当前重点**：P0 分步实施计划 Task 1–19 全部完成（工程基础、迁移与就绪、安全原语/审计、签名密钥、用户目录与认证、管理员与会话、SSO 会话账本、OIDC 适配器、客户端与访问分配、OIDC Provider/UserInfo、自助门户、管理控制台、审计与清理、容器化/备份恢复、浏览器 E2E 与跨语言互操作/重启持久化、安全收口与验收对照）。剩余验收待办：在具备 Python 3 的环境补跑 Python 互操作脚本；详见 `docs/验收对照.md`。

## 里程碑

- [x] 需求评审：确认 `docs/需求文档.md` 立项决策，形成需求基线（v1.1，2026-12-20）
- [x] 技术设计：完成架构方案选择与设计评审，设计文档获批（2026-12-20）
- [x] 实施计划：完成 P0 分步实施计划并评审（2026-12-20）
- [ ] P0 首期 MVP：用户目录、密码登录与限速、平台会话、分组、应用/客户端管理、应用访问授权、OIDC Discovery/Authorize/Token/UserInfo/JWKS、Authorization Code + PKCE、管理控制台、审计日志、签名密钥、持久化与备份
- [ ] P1：MFA（TOTP + 恢复码）、SMTP 邮件发送与邮箱验证、自助密码找回、refresh token 与轮换、令牌撤销/自省、RP-Initiated Logout、授权同意页、设备授权、client_credentials、应用管理员/审计员委派、管理 REST API、品牌与多语言、指标监控
- [ ] P2：WebAuthn/Passkey、多租户、SAML 2.0、SCIM 2.0、LDAP/AD 同步、上游身份源联邦、Webhook、HSM/KMS、高可用

## 开放问题

需求层面的开放问题已收敛；架构方案与设计细节在技术设计评审中确认。
- 验收待办：Python 互操作脚本已交付但本机无 Python 解释器，未执行；不得标 PASS，需在具备 Python 3 的环境按 `README.md` 补验。
