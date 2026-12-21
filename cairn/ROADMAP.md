# sso-idp 路线图

**当前重点**：按 P0 分步实施计划推进实现（Task 1 工程基础与配置、Task 2 数据库迁移/系统设置/就绪检查、Task 3 安全原语/一次性令牌/审计、Task 4 签名密钥与 JWKS、Task 5 用户目录与账号生命周期、Task 6 用户密码认证/锁定/限速、Task 7 管理员初始化/认证与会话、Task 8 用户 SSO 会话账本与撤销原语、Task 9 PostgreSQL OIDC 适配器、Task 10 客户端登记/secret 加密轮换与 Provider 元数据、Task 11 分组与访问分配、Task 12 OIDC Provider/JWT Access Token/自建 UserInfo/登录交互、Task 13 用户激活/密码重置与 /account 自助门户、Task 14 管理控制台基础、Task 15 管理控制台客户端/访问分配/会话/设置/密钥/管理员、Task 16 审计查询页/后台清理任务/就绪检查收口、Task 17 容器化/迁移 CLI/备份恢复/运维文档已完成；下一步 Task 18 浏览器 E2E 与跨语言互操作、Task 19 安全收口与 P0 验收）。

## 里程碑

- [x] 需求评审：确认 `docs/需求文档.md` 立项决策，形成需求基线（v1.1，2026-12-20）
- [x] 技术设计：完成架构方案选择与设计评审，设计文档获批（2026-12-20）
- [x] 实施计划：完成 P0 分步实施计划并评审（2026-12-20）
- [ ] P0 首期 MVP：用户目录、密码登录与限速、平台会话、分组、应用/客户端管理、应用访问授权、OIDC Discovery/Authorize/Token/UserInfo/JWKS、Authorization Code + PKCE、管理控制台、审计日志、签名密钥、持久化与备份
- [ ] P1：MFA（TOTP + 恢复码）、SMTP 邮件发送与邮箱验证、自助密码找回、refresh token 与轮换、令牌撤销/自省、RP-Initiated Logout、授权同意页、设备授权、client_credentials、应用管理员/审计员委派、管理 REST API、品牌与多语言、指标监控
- [ ] P2：WebAuthn/Passkey、多租户、SAML 2.0、SCIM 2.0、LDAP/AD 同步、上游身份源联邦、Webhook、HSM/KMS、高可用

## 开放问题

需求层面的开放问题已收敛；架构方案与设计细节在技术设计评审中确认。
