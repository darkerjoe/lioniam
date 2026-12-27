# Changelog

## Unreleased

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
