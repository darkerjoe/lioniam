# LionIAM

LionIAM 是平台的统一身份与访问管理服务（IAM），独立部署、独立数据库、独立发布。当前仓库处于 **M1 工程骨架** 阶段：后端 Liongo v0.20.0 运行时装配、配置/日志/密钥/数据库迁移/邮件/Outbox 骨架，以及 `web/auth`、`web/admin` 两个前端工程已就绪；业务用例与 OAuth2/OIDC 协议实现从 M2/M3 开始。

- Go module：`github.com/darkerjoe/lioniam`
- 框架基线：`github.com/darkerjoe/liongo v0.20.0`（import 不带 `/v8`）
- 项目设计文档（本机权威副本）：`C:\doc-workspace\lioniam`，入口为 `README.md`
- 管理后台：基于 LionUI v0.1.0（`C:\ws-lionui`）导出的独立项目，依赖其 vendor tarball
- 认证前端：独立 React/AntD SPA，与管理后台同仓库、独立构建

> 代码实现严格跟随已确认文档：REST 管理 API 保留 `/v1/admin/...`；OAuth2/OIDC 标准端点走显式 handler；`/v1/auth/*` 使用 Liongo MVC；业务用例按 DDD 组织；DDD Dispatcher 为可选 fallback，不作为公开 API 的替代；OAuth 标准响应不套 Liongo 信封。

---

## 目录

```text
cmd/              后端进程入口：lioniam、lioniam-worker、lioniam-migrate、lioniam-admin
bootstrap/        Liongo App、Route/Action、MVC/DDD 装配与顶层 HTTP 分区
identity/         身份上下文（M1 仅有认证 MVC 占位控制器）
oauth/            OAuth2/OIDC 上下文（M1 仅有显式协议 handler 骨架）
audit/            审计/Outbox 领域与 M1 Worker 骨架
platform/         配置、日志、时钟、ID、数据库/迁移、crypto、邮件、HTTP server、响应信封
configs/          Liongo 运行配置（app.json）
ops/migrations/   版本化 PostgreSQL 迁移
web/auth/         认证前端 SPA
web/admin/        管理后台 SPA（LionUI）
deploy/           配置样例
api/              OpenAPI 占位（M0 后续产物）
```

---

## 本地开发

### 环境

- Go 1.26+（`go.mod` 声明 `go 1.26.0`）
- Node `^20.19.0 || >=22.12.0`，pnpm 10
- PostgreSQL 16+（本地可用测试实例；生产基线为 PostgreSQL 16）

### 依赖本地框架（未推送远端时）

当前 `github.com/darkerjoe/liongo v0.20.0` 在本地检出 `C:\lg-workspace\liongo`。在 `go.work` 中把它加入 workspace，并对内部模块关闭 sumdb 校验：

```powershell
Copy-Item .\go.work.example .\go.work
$env:GOPRIVATE = 'github.com/darkerjoe/*'
go test ./...
```

> `go.work` 是本地文件，不提交；远端可获取 v0.20.0 后可直接使用 `go.mod`，无需 `go.work`。`go.work.example` 中的路径按当前机器布局填写，换机器时调整。

### 后端

```powershell
$env:GOPRIVATE = 'github.com/darkerjoe/*'
$env:LIONIAM_ENV = 'development'
$env:LIONIAM_PUBLIC_URL = 'http://localhost:8080'
$env:LIONIAM_DB_DSN = 'postgres://postgres:postgres@127.0.0.1:5432/lioniam?sslmode=disable'
$env:LIONIAM_MAIL_BACKEND = 'log'

# 健康检查（无数据库时 /readyz 返回 503）
go run ./cmd/lioniam

# 迁移
go run ./cmd/lioniam-migrate -action up
go run ./cmd/lioniam-migrate -action down

# Worker（Outbox 轮询骨架）
go run ./cmd/lioniam-worker

# 运维 CLI：版本与签名密钥生成
go run ./cmd/lioniam-admin version
go run ./cmd/lioniam-admin gen-key -out ./secrets/signing-key.pem -alg RS256
```

最小可用端点：

- `GET /healthz` → `{"status":"ok"}`
- `GET /readyz` → 检查 PostgreSQL 连接（开发环境无 DSN 时为 503）
- `GET /metrics` → Prometheus 指标
- `GET /v1/auth/session` → MVC Fallback 占位（`authenticated:false`, `m1_placeholder:true`）
- `GET /oauth2/token` → 显式 OAuth handler 占位（标准 `error` 结构，501；M3 替换）
- `GET /.well-known/openid-configuration` → 同上

无数据库时可以启动 HTTP 服务做健康/路由冒烟；Worker 和生产模式必须有数据库。

### 前端

```powershell
cd web
pnpm install
pnpm -r typecheck
pnpm -r build

# 开发服务器
pnpm dev:auth    # http://127.0.0.1:5182/auth/login
pnpm dev:admin   # http://127.0.0.1:5180/admin/dashboard
```

管理员后台由 LionUI starter 导出后改为 LionIAM 路由，LionUI 依赖在 `web/admin/vendor/dmt-lionui-react-0.1.0.tgz`。前端当前为页面骨架：登录、管理页面仅占位，API/OAuth 登录在 M2/M3 接入。

Playwright 骨架位于 `web/playwright.config.ts` 与 `web/tests/`。首次执行前安装浏览器：

```powershell
pnpm test:e2e:install
pnpm test:e2e
```

### CI 与私有框架仓库

后端 CI 需要读取 `github.com/darkerjoe/liongo` 的 `v0.20.0` tag。该仓库为私有仓库时，请在 GitHub 仓库的 Actions secrets 中新增：

- `LIONGO_READ_TOKEN`：细粒度 PAT，对 `darkerjoe/liongo` 具有 `Contents: Read` 权限（classic PAT 的 `repo` scope 也可以）。

CI 使用该 token 通过 `actions/checkout` 检出框架的 `v0.20.0` tag 到工作区 `framework/`，然后以 `GOWORK=off` 执行临时 `go mod edit -replace github.com/darkerjoe/liongo=./framework`，不通过 Go 私有模块的 git 下载路径。若将 `darkerjoe/liongo` 设为 public，则不配置该 secret 也可以正常检出。

> 需要在框架仓库确认 `v0.20.0` tag 已推送；当前远端 tag 指向 `f860713`（main）。

排查顺序：

1. 确认 secret 建在 **`darkerjoe/lioniam`** 仓库，而不是 `darkerjoe/liongo`；名字必须为 `LIONGO_READ_TOKEN`。
2. 确认它是 **Repository secret**，不是 Environment secret（除非 backend job 配置了对应 environment）。
3. 确认 PAT 的 resource owner 是 `darkerjoe`，Repository access 明确包含 `darkerjoe/liongo`，权限至少 `Contents: Read`；若使用 classic PAT，授权 `repo` scope。
4. CI 日志中 `Check framework read token` 若输出 `LIONGO_READ_TOKEN is not configured`，说明第 1/2 条未满足；若该步骤正常而后面的 `Checkout framework with token` 失败，说明第 3 条（token 权限/过期/SSO）需要检查。

---

## 当前 M1 范围

已完成/已提供：

- Liongo `App`、显式 Route/Action、MVC Fallback、DDD Registry 装配；
- 顶层 HTTP 分区：OAuth 显式 handler、`/oauth2/*`/`/.well-known/*`、`/metrics`、Liongo App；
- `/healthz`、`/readyz`；请求 ID、访问日志、基础安全头与 panic 恢复；
- 环境配置（`LIONIAM_*`）、slog、Clock、UUIDv7；
- PostgreSQL pgx 连接池、版本化 SQL 迁移器及 `0001_platform`（Outbox 表）迁移；
- 文件密钥提供者、JWT 签名器、随机/哈希/PKCE 工具；
- 邮件 Sender（log/SMTP）、Outbox 仓储与 Worker 骨架；
- `web/auth` 与 `web/admin` 前端骨架、pnpm workspace、Playwright 骨架；
- 基础单元测试（配置、crypto、迁移解析、Worker、HTTP 路由/Fallback/OAuth 分区）。

明确未实现（后续里程碑）：

- 完整认证 JSON API（Cookie/CSRF/会话）、用户/注册/邀请/审核、密码重置；
- OAuth2/OIDC 授权、令牌、JWKS、introspection、revocation、userinfo、logout；
- 应用/凭据/权限目录、RBAC/ACL、Admin/Runtime API、Go SDK；
- 管理后台业务页面、`web/auth` 真实表单与 OAuth 登录；
- 部署编排（Docker/K8s）、CI 之外的生产可观测性与运维流程。

## 验证记录

- `go test ./...`、`go vet ./...`、`go build ./...` 通过；
- 迁移在临时 PostgreSQL 18 实例上执行 `up → down → up` 通过（生产基线仍为 PostgreSQL 16）；
- `pnpm -r build` 通过（admin/auth 均构建成功）；
- 本地配置样例见 `deploy/config.example.env`。
