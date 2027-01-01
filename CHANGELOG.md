# Changelog

## Unreleased

- 管理后台升级到 `@dmt/lionui-react@0.3.0` 本地 tarball 并完成管理后台构建验证（后续发布到内部 registry 后改为版本依赖）
- 修复 Enrollment 审计 actor_type 使用 `application` 与数据库约束不一致导致 Enrollment 500 的问题；改为约束允许的 `app` 并补回归断言
- 框架依赖升级到 `github.com/darkerjoe/liongo v0.40.3`（x/net GO-2026-7052 与 WriteAny 修复）
- 通用认证架构：应用侧 Enrollment、通用认证驱动、多端微信适配、provider 应用级配置、注册后自动登录
- 密码、短信、微信登录统一接入 `AuthenticationService`/challenge/authenticator 模型
- 新增账号认证器管理：列表、SMS / WeChat / Email 绑定、移除，并保护最后一个认证器
- 管理后台新增认证 Provider 管理页面与应用 allowed_auth_methods 配置
- 新增通用 HTTP SMS 网关发送器（provider config endpoint + secret_refs api_key）
- Web 使用 enrollment handoff ticket 自动登录；小程序/App 使用标准 OAuth2 authorization_code + PKCE 自动登录
- 新增 provider 管理 API（全局/应用级配置与 secret_refs）
- 清理旧链路：移除自注册、注册审核、旧登录/密码重置/邀请凭据链路
- 迁移删除 `credentials`、`one_time_tokens`、`user_registration_requests`
- 完整文档迁移到团队文档中心 `C:\doc-workspace\lioniam`
- 代码仓库仅保留 README、LICENSE、CHANGELOG 最小入口

## 2026-12-27

- 默认历史投影切换为 `LIONIAM_HISTORY_MODE=liongo`
- 增加 shadow checkpoint lease、多 worker Projector 支持
- 增加历史回填就绪校验、Projection 生命周期指标和告警
- 完成本地数据库迁移到 schema 23

## M4

- authz 引擎、Runtime API、Admin API、授权审计
- Go SDK / core.Authorizer 适配器
- 管理后台全量页面、租户隔离、越权和并发测试

## M1-M3

- 身份、注册审核、租户、邀请、角色、OAuth2/OIDC、应用和客户端
- PostgreSQL 存储、Outbox、Audit、Admin CLI、认证前端
