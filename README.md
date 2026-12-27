# LionIAM

LionIAM 是平台的统一身份与访问管理服务（IAM），独立部署、独立数据库、独立发布。当前仓库 **M4 已完成实现与本地验证，M5 安全门禁与试点进行中**：M1、M2、M3、M4 已完成；M4 已落地 authz 引擎、Runtime API、完整 Admin API、authorize 决策审计、Go SDK/`core.Authorizer` 适配器、`web/admin` 全量管理页面，以及租户隔离/越权/并发/审计系统测试与管理后台 E2E。M5 已开始补充 OAuth2/OIDC 一致性、客户端认证响应和本地启动/验证工具；外部渗透测试、正式一致性套件执行和试点应用验收仍需完成。

- Go module：`github.com/darkerjoe/lioniam`
- 框架基线：`github.com/darkerjoe/liongo v0.40.2`（import 不带 `/v8`）
- Shadow Projection：支持 `lioniam-admin shadow-history` 对 outbox snapshot 做只读 shadow，并与当前事件历史比较；支持 outbox sequence、持久 shadow checkpoint、差异报告、ops/admin `shadow/history/compare` 动作、访问日志/失败指标和 Prometheus 告警规则；详见 [29-Shadow-Projection验证](C:/doc-workspace/lioniam/29-Shadow-Projection验证.md)
- History projection 切换：支持 `LIONIAM_HISTORY_MODE=legacy|dual|shadow|liongo`，默认 `liongo`（需先执行迁移与 `history-backfill`）；支持历史回填、checkpoint 对齐、多 worker lease、读路径切换和回滚；方案见 [30-Liongo-Projection生产切换方案](C:/doc-workspace/lioniam/30-Liongo-Projection生产切换方案.md)
- DDD 骨架选择性接入：Audit Query/Command 使用 Liongo CQRS，Audit/Tenant/Identity/Application/Authz 查询侧使用 Liongo DTO/ReadDAO（含应用申请/事件历史、租户邀请/成员、角色、平台管理员、角色绑定、资源授权列表），已接入 Metrics/Trace 中间件；边界和后续计划见 [27-Liongo-DDD选择性接入](C:/doc-workspace/lioniam/27-Liongo-DDD选择性接入.md)
- 项目设计文档（本机权威副本）：`C:\doc-workspace\lioniam`，入口为 `README.md`
- 管理后台：基于 LionUI v0.1.0（`C:\ws-lionui`）导出的独立项目，依赖其 vendor tarball
- 认证前端：独立 React/AntD SPA，与管理后台同仓库、独立构建

> 代码实现严格跟随已确认文档：REST 管理 API 保留 `/v1/admin/...`；OAuth2/OIDC 标准端点走显式 handler；`/v1/auth/*` 使用 Liongo MVC；业务用例按 DDD 组织；DDD Dispatcher 为可选 fallback，不作为公开 API 的替代；OAuth 标准响应不套 Liongo 信封。

---

## 目录

```text
cmd/              后端进程入口：lioniam、lioniam-worker、lioniam-migrate、lioniam-admin、lioniam-ops
bootstrap/        Liongo App、Route/Action、MVC/DDD 装配与顶层 HTTP 分区
identity/         身份上下文（domain/infra/service/interfaces；M2 认证与注册服务）
oauth/            OAuth2/OIDC 上下文（授权/令牌/自省/撤销/UserInfo/Logout/JWKS）
audit/            审计/Outbox 领域、仓储与 Worker（M2 起发送邮件事件）
platform/         配置、日志、时钟、ID、数据库/迁移、crypto、邮件、HTTP server、响应信封
configs/          Liongo 运行配置（app.json）
ops/migrations/   版本化 PostgreSQL 迁移
web/auth/         认证前端 SPA
web/admin/        管理后台 SPA（LionUI）
deploy/           配置样例
api/              OpenAPI 3.0.3 初稿（65 paths / 81 operations）
```

---

## 本地开发

### 环境

- Go 1.26.12+（`go.mod` 声明 `go 1.26.12`，包含 Go 标准库安全补丁）
- Node `^20.19.0 || >=22.12.0`，pnpm 10
- PostgreSQL 16+（本地可用测试实例；生产基线为 PostgreSQL 16）

### 依赖本地框架（未推送远端时）

当前 `github.com/darkerjoe/liongo v0.40.2` 在本地检出 `C:\lg-workspace\liongo`。在 `go.work` 中把它加入 workspace，并对内部模块关闭 sumdb 校验：

```powershell
Copy-Item .\go.work.example .\go.work
$env:GOPRIVATE = 'github.com/darkerjoe/*'
go test ./...
```

> `go.work` 是本地文件，不提交；远端可获取 v0.40.2 后可直接使用 `go.mod`，无需 `go.work`。`go.work.example` 中的路径按当前机器布局填写，换机器时调整。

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

# M2 运维 CLI（需要 LIONIAM_DB_DSN；-print-link 仅在 development/test 输出）
go run ./cmd/lioniam-admin bootstrap-admin -email admin@example.com -password "..." -display-name "Platform Admin"
go run ./cmd/lioniam-admin create-tenant -name Acme -slug acme
go run ./cmd/lioniam-admin approve-registration -email user@example.com -reviewer-email admin@example.com -print-link
go run ./cmd/lioniam-admin reject-registration -email user@example.com -reviewer-email admin@example.com -reason "..."
go run ./cmd/lioniam-admin invite -tenant-id <uuid> -email user@example.com -invited-by admin@example.com -role-codes tenant_admin -print-link

# M3 OAuth 客户端与管理后台客户端
go run ./cmd/lioniam-admin create-app -name "OAuth Demo" -slug oauth-demo -client-type public \
  -redirect-uris "http://127.0.0.1:5180/admin/oauth/callback" \
  -grant-types "authorization_code,refresh_token" -scopes "openid,profile,email,offline_access,iam.runtime"
go run ./cmd/lioniam-admin ensure-admin-client
```

`ensure-admin-client` 会创建或复用 `iam-admin` 公开客户端，打印 `client_id` 与 `VITE_IAM_ADMIN_CLIENT_ID` 配置行；默认回调为 `http://127.0.0.1:5180/admin/oauth/callback`。

用户资料维护（OIDC profile claims）：

```powershell
go run ./cmd/lioniam-admin set-user-profile -email admin@example.com -locale en-US -timezone UTC -profile-file .\admin-profile.json
```

M3 运维命令补充：

```powershell
# 应用凭据：创建/列表/退役/撤销
go run ./cmd/lioniam-admin create-app-secret -app-id <app_id> -actor-email admin@example.com
go run ./cmd/lioniam-admin list-app-secrets -app-id <app_id>
go run ./cmd/lioniam-admin retire-app-secret -app-id <app_id> -secret-id <secret_id> -actor-email admin@example.com
go run ./cmd/lioniam-admin revoke-app-secret -app-id <app_id> -secret-id <secret_id> -actor-email admin@example.com

# 应用接入申请与目录
go run ./cmd/lioniam-admin create-app-request -applicant-email user@example.com -name "Demo App" -slug demo-app \
  -redirect-uris "https://demo.example.com/callback" -grant-types "authorization_code,refresh_token" \
  -scopes "openid,profile,offline_access" -catalog-file .\catalog.json
go run ./cmd/lioniam-admin list-app-requests -status pending_review
go run ./cmd/lioniam-admin approve-app-request -request-id <request_id> -reviewer-email admin@example.com
go run ./cmd/lioniam-admin reject-app-request -request-id <request_id> -reviewer-email admin@example.com -reason "not eligible"
go run ./cmd/lioniam-admin register-resource-type -app-id <app_id> -key workflow -actor-email admin@example.com
go run ./cmd/lioniam-admin register-permission -app-id <app_id> -resource workflow -action read -actor-email admin@example.com

# 签名密钥轮换（重叠窗口：先登记 next → 激活新密钥 → 旧密钥退役）
go run ./cmd/lioniam-admin register-signing-key -kid v2 -alg RS256 -file .\secrets\signing-key-v2.pem
go run ./cmd/lioniam-admin activate-signing-key -kid v2
go run ./cmd/lioniam-admin retire-signing-key -kid v1
go run ./cmd/lioniam-admin list-signing-keys
```

`approve-app-request` 会一次性输出 `client_secret`，仅显示一次；审批会同时创建应用、首个 secret、申请的接入目录条目和审计事件。

`create-tenant` 会预置 `tenant_admin` 系统角色并绑定租户级权限；`invite` 通过 `-role-codes` 指定目标角色（角色必须属于该租户）。`approve-registration`/`reject-registration` 要求 reviewer 是 `platform_admins` 成员；`-print-link` 是本地开发便利开关，生产环境请配置 SMTP 并依赖 Worker 发信。

最小可用端点：

- `GET /healthz` → `{"status":"ok"}`
- `GET /readyz` → 检查 PostgreSQL 连接（开发环境无 DSN 时为 503）
- `GET /metrics` → Prometheus 指标
- `GET /v1/auth/session` → 当前会话 + 下发 `lioniam_csrf` Cookie/CSRF token（无 DB 时返回未登录）
- `/v1/auth/*` → 注册/验证/审核后激活/登录/登出/密码重置（Cookie + CSRF；无 DB 时非 session 接口返回 503）
- `GET /.well-known/openid-configuration`、`GET /oauth2/jwks` → 发现文档与 JWKS
- `GET /oauth2/authorize`、`POST /oauth2/token` → 授权码 + PKCE、刷新轮换、Client Credentials
- `POST /oauth2/introspect`、`POST /oauth2/revoke`、`GET/POST /oauth2/userinfo`、`GET/POST /oauth2/logout`
- Runtime API（Bearer 令牌 + `iam.runtime`）：`POST /v1/principals/resolve`、`POST /v1/authz/authorize`、`POST /v1/authz/authorize:batch`、`GET /v1/authz/revision`、`POST/GET /v1/grants`、`DELETE /v1/grants/{grant_id}`
- Admin API（Bearer 用户令牌 + `iam.admin`，平台/租户管理员校验）：`GET /v1/admin/me`；`/v1/admin/tenants/{tenant_id}/roles`、`/roles/{role_id}`、`/roles/{role_id}/permissions`；`/role-bindings`、`/role-bindings/{binding_id}`；`/grants`、`/grants/{grant_id}` 的管理
- 应用管理 API：`POST /v1/application-requests`；`/v1/admin/applications`、`/applications/{app_id}`、`/disable`、`/enable`、`/secrets`、`/secrets/{secret_id}/retire|revoke`、`/resource-types`、`/permissions`；`/v1/admin/application-requests` 列表与审批/拒绝
- 审计与平台管理员：`GET /v1/admin/audit-events`（平台管理员全局或租户管理员本租户 `iam.audit.read`）；`/v1/admin/platform-admins` 列表/授予/撤销（禁止移除最后一个平台管理员）
- 用户与注册审核：`/v1/admin/users` 列表/详情/禁用/启用/注销；`/v1/admin/registration-requests` 列表/详情/审批/拒绝（支持目标租户与角色绑定，禁止自审批）
- 租户/成员/邀请：`/v1/admin/tenants` 列表/创建，`/tenants/{tenant_id}` 详情/更新；`/tenants/{tenant_id}/members` 列表/添加/调整/移除；`/tenants/{tenant_id}/invitations` 列表/创建/撤销
- Go SDK：`sdk/go` 独立模块，覆盖 Runtime API（resolve/authorize/batch/revision/grants）与 `core.Authorizer` 远程适配器
- 权限目录查询：`GET /v1/admin/permissions?tenant_id=&app_id=`（管理后台角色/权限选择器，平台管理员或带 `tenant_id` 的 `iam.role.manage`）
- `web/admin`：管理员上下文与租户切换、总览统计、用户管理、注册审核、租户/成员/邀请、应用/凭据/接入申请/权限目录、角色/绑定/资源 ACL、审计、平台管理员页面（API client、加载/空/错误/权限不足状态、危险操作确认）

无数据库时可以启动 HTTP 服务做健康/路由冒烟；Worker、认证写接口和生产模式必须有数据库。

### Projection 管理鉴权与审计

Liongo Projection Worker 的管理端点使用通用扩展点，不直接依赖 LionIAM：

```go
worker, err := projection.NewWorkerWithOptions(projectors, projection.WorkerOptions{
    Addr:           ":9090",
    AdminAuthorizer: projectionadmin.NewAuthorizer(app.OAuthSvc, app.Authz),
    MaintenanceAuditor: projectionadmin.NewAuditor(auditinfra.NewAuditStore(app.DB)),
})
```

授权规则：

```text
Authorization: Bearer <LionIAM access token>
scope: iam.admin
无租户请求头：要求平台管理员
携带 X-LionIAM-Tenant-ID：要求 iam.projection.manage 租户权限
```

审计：

```text
POST /v1/internal/audit-events
Authorization: Bearer <client token with iam.audit.write>
```

Liongo 的 `projection.MaintenanceEvent` 会被 `projectionadmin.Auditor` 映射为：

```text
action: projection.rebuild / projection.replay
target_type: projection
target_id: <projection name>
result: success / failure
```

跨服务统一审计可使用：

```go
writer := projectionadmin.NewRemoteAuditWriter(
    "https://iam.example.com/v1/internal/audit-events",
    serviceToken,
)
auditor := projectionadmin.NewAuditor(writer)
```

Liongo v0.39+ 的通用管理接口使用 `ops/admin`：

```go
registry := admin.NewRegistry()
worker.RegisterAdmin(registry)
handler := registry.Handler(admin.HandlerOptions{
    Authorizer: projectionadmin.NewAuthorizer(app.OAuthSvc, app.Authz),
    Auditor:    projectionadmin.NewAuditor(auditStore),
})
```

`projectionadmin.Authorizer` 实现 `ops/admin.Authorizer`，`projectionadmin.Auditor` 实现 `ops/admin.Auditor`。

Shadow history 通过独立进程暴露 ops/admin：

```powershell
$env:LIONIAM_OPS_ADMIN_ADDR = '127.0.0.1:9090'
$env:LIONIAM_OPS_ADMIN_ALLOWED_CIDRS = '127.0.0.1/32,::1/128'
# 生产启用 ops/admin 时必须配置 TLS cert/key
go run ./cmd/lioniam-ops
```

挂载的组件动作：

```text
shadow/history/compare
```

默认只允许回环 CIDR；网络限制按直接 RemoteAddr 校验，不信任 X-Forwarded-For。详细说明见 [29-Shadow-Projection验证](<C:/doc-workspace/lioniam/29-Shadow-Projection验证.md>)。

新增权限迁移：

```text
ops/migrations/postgres/0020_projection_manage.up.sql
```

新增权限：

```text
iam.projection.manage
```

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

管理员后台由 LionUI starter 导出后改为 LionIAM 路由，LionUI 依赖在 `web/admin/vendor/dmt-lionui-react-0.1.0.tgz`。`web/auth` 已接入登录、注册申请、验证、激活、忘记/重置密码、登出表单与 `/v1/auth/*`。

`web/admin` 已接入 `iam-admin` 公开客户端的授权码 + PKCE 登录，access token 只保存在页面内存中，支持 SSO 静默续期与内存态路由守卫。`VITE_IAM_ADMIN_CLIENT_ID` 来自数据库里的 `iam-admin` 应用，**必须**写入 `web/admin/.env.local` 后再启动管理后台开发服务器。

如果完全没有现成的数据库/配置/服务，只需要已安装 Go、Node/pnpm、PostgreSQL，在仓库根目录运行：

```powershell
.\first-login.bat
```

它会使用 `.tmp\dev-pgdata` 启动本地 PostgreSQL、迁移、创建 `admin@example.com`、写入 `.env.local` 并启动三个服务。默认登录账号：

```text
http://127.0.0.1:5180/admin/dashboard
admin@example.com / admin password 12345
```

已有数据库/服务时也可用脚本：

```powershell
# 在启动后端的同一个 PowerShell 窗口（已设置 $env:LIONIAM_DB_DSN）：
.\setup-admin-client.bat

# 或一键启动后端、认证前端、管理后台（自动迁移、确保签名密钥、写 .env.local）：
.\dev-up.bat
```

若换了新窗口，才需要显式指定 DSN。按本文本地开发示例是 `lioniam` 库；按 [12-测试指南](<C:/doc-workspace/lioniam/12-测试指南.md>) 第 2 步创建的是 `lioniam_test` 库：

```powershell
.\setup-admin-client.bat -Dsn "postgres://postgres@127.0.0.1:5432/lioniam?sslmode=disable"
# 或
.\setup-admin-client.bat -Dsn "postgres://postgres@127.0.0.1:5432/lioniam_test?sslmode=disable"
```

脚本会重建/复用 `iam-admin` 客户端并覆盖 `web/admin/.env.local` 中的 `VITE_IAM_ADMIN_CLIENT_ID`；修配置后需重启管理后台开发服务器。启动后打开 `http://127.0.0.1:5180/admin/dashboard`，会跳转到认证前端登录。完整说明见 [15-本地验证一页通](<C:/doc-workspace/lioniam/15-本地验证一页通.md>)。

Playwright 用例位于 `web/playwright.config.ts` 与 `web/tests/`。首次执行前安装浏览器：

```powershell
pnpm test:e2e:install
pnpm test:e2e
```

`pnpm test:e2e` 用 route mock 覆盖认证前端登录 CSRF、注册、flow 品牌，以及 `web/admin` 的 iam-admin PKCE 回调、令牌交换与用户信息。真实后端浏览器 E2E 需要先在 `127.0.0.1:8080` 启动带 PostgreSQL 的 LionIAM，并准备一个可登录用户；邀请链接激活用例还需要 `lioniam-admin` 可执行文件和数据库 DSN。认证前端真实 E2E：

```powershell
$env:LIONIAM_E2E_BACKEND='1'
$env:LIONIAM_E2E_EMAIL='e2e@example.com'
$env:LIONIAM_E2E_PASSWORD='...'
$env:LIONIAM_E2E_ADMIN_BIN='C:\ws-lioniam\.tmp\lioniam-admin.exe'
$env:LIONIAM_DB_DSN='postgres://.../lioniam?sslmode=disable'
pnpm test:e2e:real
```

`LIONIAM_E2E_BACKEND=1` 只是让 Playwright 跳过用例的开关；它会继承当前 PowerShell 进程环境变量。邀请用例使用 `LIONIAM_E2E_ADMIN_BIN` 调用 `create-tenant`/`invite`，并用 `LIONIAM_DB_DSN` 访问数据库。Vite 开发代理设置 `changeOrigin: false`，使后端 Origin/CSRF 校验看到的是认证前端 host（`127.0.0.1:5182`）。

管理后台真实 OAuth E2E 需要先创建 `iam-admin` 客户端并把 `client_id` 注入 Vite，同时准备一个平台管理员。若 8080 被占用，可用 `LIONIAM_BACKEND_URL` 让 Vite 代理指向其他后端端口：

```powershell
$env:LIONIAM_ADMIN_E2E='1'
$env:LIONIAM_ADMIN_E2E_EMAIL='admin@example.com'
$env:LIONIAM_ADMIN_E2E_PASSWORD='...'
$env:VITE_IAM_ADMIN_CLIENT_ID='<ensure-admin-client 输出的 client_id>'
$env:LIONIAM_BACKEND_URL='http://127.0.0.1:8080'
pnpm exec playwright test tests/admin-real.spec.ts
```

### CI 与私有框架仓库

后端 CI 需要读取 `github.com/darkerjoe/liongo` 的 `v0.40.2` tag。该仓库为私有仓库时，请在 GitHub 仓库的 Actions secrets 中新增：

- `LIONGO_READ_TOKEN`：细粒度 PAT，对 `darkerjoe/liongo` 具有 `Contents: Read` 权限（classic PAT 的 `repo` scope 也可以）。

后端 CI 使用该 token 通过 `actions/checkout` 检出框架的 `v0.40.2` tag 到工作区 `framework/`，然后以 `GOWORK=off` 执行临时 `go mod edit -replace github.com/darkerjoe/liongo=./framework`，不通过 Go 私有模块的 git 下载路径。若将 `darkerjoe/liongo` 设为 public，则不配置该 secret 也可以正常检出。

CI 还包含：

- **PostgreSQL 16 迁移门禁**：`postgres:16` service container 上执行 `migrate up → down → up`；
- **Go 漏洞扫描**：`govulncheck` v1.11.0；
- **Go 静态安全扫描**：`gosec` v2.31.0；主模块排除 `web`/`framework`/`sdk`，`sdk/go` 单独扫描；
- **前端 Lint**：`pnpm lint`（ESLint 9 flat config）；
- **前端依赖审计**：`pnpm audit`（含 devDependencies）；
- **前端 E2E**：安装 Playwright Chromium 后运行 `pnpm test:e2e`。

> 需要在框架仓库确认 `v0.40.2` tag 已推送；当前远端 tag 指向 `425de28`（main）。

排查顺序：

1. 确认 secret 建在 **`darkerjoe/lioniam`** 仓库，而不是 `darkerjoe/liongo`；名字必须为 `LIONGO_READ_TOKEN`。
2. 确认它是 **Repository secret**，不是 Environment secret（除非 backend job 配置了对应 environment）。
3. 确认 PAT 的 resource owner 是 `darkerjoe`，Repository access 明确包含 `darkerjoe/liongo`，权限至少 `Contents: Read`；若使用 classic PAT，授权 `repo` scope。
4. CI 日志中 `Check framework read token` 若输出 `LIONGO_READ_TOKEN is not configured`，说明第 1/2 条未满足；若该步骤正常而后面的 `Checkout framework with token` 失败，说明第 3 条（token 权限/过期/SSO）需要检查。

---

## 当前进度

**M1 已完成：**

- Liongo `App`、显式 Route/Action、MVC Fallback、DDD Registry 装配；
- 顶层 HTTP 分区：OAuth 显式 handler、`/oauth2/*`/`/.well-known/*`、`/metrics`、Liongo App；
- `/healthz`、`/readyz`；请求 ID、访问日志、基础安全头与 panic 恢复；
- 环境配置（`LIONIAM_*`）、slog、Clock、UUIDv7；
- PostgreSQL pgx 连接池、版本化 SQL 迁移器；
- 文件密钥提供者、JWT 签名器、随机/哈希/PKCE 工具；
- 邮件 Sender（log/SMTP）、Outbox 仓储与 Worker；
- `web/auth` 与 `web/admin` 前端骨架、pnpm workspace、ESLint、Playwright。

**M2 已完成：**

- 身份、租户、应用、OAuth、授权、审计表的完整迁移骨架（`0002`–`0009`）；
- PBKDF2 密码哈希/校验/策略（与 identity 模块编码格式兼容）、事务上下文；
- 注册申请→邮箱验证→审核→激活、登录/会话/登出、密码重置领域与用例服务；
- `/v1/auth/*` MVC API：Cookie、CSRF、统一信封；`/v1/auth/flow` 返回授权请求品牌/scopes/登录态；服务层测试覆盖注册激活与重置流程；
- 租户/成员/邀请仓储与用例：租户创建、邀请创建、邀请令牌接受与成员关系；`/v1/auth/activate` 同时接受审核激活令牌和邀请令牌；
- 租户创建预置 `tenant_admin` 与默认 `member` 系统角色，邀请可携带角色并在接受时转换为 `role_bindings`；注册审核禁止自审；
- Worker 处理 `email.send` Outbox 事件（log/SMTP）；邮件正文 AES-256-GCM 加密，Worker 使用同一 `LIONIAM_EMAIL_PAYLOAD_KEY` 解密；
- 登录、注册、密码重置请求、邀请分别限流；认证/审核关键操作写 `audit_events`，自审拒绝写 denied 审计；
- 注册申请携带 `requested_tenant_id` 激活时创建成员关系并绑定默认 `member` 角色；
- `lioniam-admin` 运维命令：`bootstrap-admin`、`create-tenant`、`approve-registration`、`reject-registration`、`invite`、`create-app`、`ensure-admin-client`、`set-claim-policy`、`set-user-profile`；
- `web/auth` 真实表单 + API 客户端；带 `request_id` 的登录页读取 `/v1/auth/flow` 展示受控品牌；Playwright 通过路由 mock 验证登录 CSRF、注册、品牌与页面（5 passed）；
- 真实后端 + PostgreSQL 的浏览器 E2E（`pnpm test:e2e:real`）覆盖登录/登出、注册/忘记密码、邀请链接激活（3 passed）。

**M3 已完成：**

- `application` 应用/客户端域、PostgreSQL 仓储、`Create`/`UpdateClient`/`AuthenticateClient` 用例；`lioniam-admin create-app` 与 `ensure-admin-client`；
- 应用凭据生命周期：confidential client 的 `app_secret` 创建、退役、撤销与元数据查询，secret 哈希存储；
- 应用接入申请：提交、列表、审批通过后创建应用 + 首个 secret、拒绝、禁止自审与非平台管理员审核；申请可携带权限目录草案并在审批时落地；
- 资源类型与权限目录：登记、唯一性/资源类型引用校验，系统应用目录保护；
- OAuth 授权请求、授权码（只存哈希、单次消费；出示后校验失败也不可重放）、refresh token 与 family 撤销仓储；
- `/oauth2/authorize`：PKCE S256、redirect URI/scope 校验、登录会话衔接、无会话跳转认证前端；负向 redirect/PKCE/response_type/scope 测试；
- `/oauth2/token`：authorization_code、refresh rotation + 复用检测、client_credentials；access/ID token 签发；
- `/.well-known/openid-configuration` 与 `/oauth2/jwks`；`signing_keys` 元数据、多活动密钥 JWKS、RS256/ES256、`register/activate/retire-signing-key` 轮换与重叠窗口；
- `/oauth2/introspect`、`/oauth2/revoke`、`/oauth2/userinfo`、`/oauth2/logout`；
- `web/admin`：`iam-admin` 公开客户端授权码 + PKCE 登录壳，access token 仅内存态，支持 SSO 静默续期、登出与路由守卫；
- 真实 PostgreSQL 集成测试覆盖 OAuth 正负向用例、应用接入申请/目录/凭据生命周期与签名密钥轮换；管理后台真实 OAuth 登录/登出 E2E 通过。

**M3 后续/未实现：**

- 当前签名密钥私钥仍通过 `signing_keys.key_ref` 指向 PEM 文件，KMS/密钥材料加密存储尚未接入；
- 过期 `oauth_authorize_requests`、`authorization_codes`、`refresh_tokens` 的清理任务尚未实现；
- Admin API（含应用接入申请 HTTP 入口、Admin 管理与角色 ACL）在 M4 实现，Go SDK 与部署编排在后续里程碑。

**M4 已完成：**

- authz 领域/仓储：`Principal`、`Decision`、`resource_grants`、`authz_revisions`、平台管理员语义；
- Principal resolve、角色权限/资源 ACL 决策、授权判定默认拒绝与平台管理员显式租户判定；
- Runtime API：`/v1/principals/resolve`、`/v1/authz/authorize`、`/v1/authz/authorize:batch`、`/v1/authz/revision`、`/v1/grants` 与 `/v1/grants/{grant_id}`；
- Runtime Bearer 认证与 subject_type/scope 边界；`/v1/grants` 仅接受服务令牌并校验应用目录归属；
- Admin API 第一批：`iam.admin` scope + 平台/租户管理员校验；`/v1/admin/me` 管理员上下文；租户角色列表/创建/详情/更新/删除；角色权限集合替换（系统角色与 `iam.*` 自定义角色保护）；角色绑定列表/创建/删除；租户 ACL 列表/创建/删除；分页 meta 与审计；
- Admin API 应用域：管理员创建/查看/更新/启用/禁用应用；应用凭据列表/创建/退役/撤销；资源类型/权限登记；应用接入申请列表/审批/拒绝；用户 token 的 `POST /v1/application-requests`；禁用应用的 access token 在 Runtime 校验中失效；
- Admin API 审计/平台管理员：审计事件按租户与过滤条件分页查询，租户管理员仅本租户；平台管理员列表/授予/撤销，禁止移除最后一个平台管理员；平台管理员变更递增所有租户策略版本；
- Admin API 用户/注册：用户查询/详情/禁用/启用/发起注销；禁用/注销撤销会话与 refresh token，access token 校验要求用户 active；注册申请按状态/租户筛选，审批可创建成员与角色绑定，禁止自审批；
- Admin API 租户/成员/邀请：租户列表/创建/详情/更新（名称、设置、启停）；成员列表/添加（user_id 或 email + 角色）/状态与角色全量替换/移除；邀请列表/创建（email、角色、有效期）/撤销；租户管理员需 `iam.member.manage`，跨租户访问拒绝；
- authorize 决策审计：`/v1/authz/authorize` 与批量请求逐条记录 `authz.authorize`，包含 allow/reason/policy_version/action/resource；审计写入失败时授权失败（fail-closed）；
- Go SDK：`sdk/go` 独立 Go module，客户端覆盖 resolve/authorize/batch/revision/grants，并提供 `core.Authorizer` 远程适配器；契约测试使用 httptest 验证请求映射、错误信封与决策映射；
- `web/admin` 第一批：集中 API client（Bearer、错误信封、401 重新授权）、AdminContext/租户切换；总览统计；用户列表/搜索/详情/启停/注销；注册申请筛选/通过/拒绝与角色分配；
- `web/admin` 第二批：租户列表/创建/编辑与当前租户详情；成员列表/添加/状态与角色全量替换/移除；邀请列表/创建/撤销；审计事件过滤/分页/元数据查看；平台管理员列表/授予/撤销；
- `web/admin` 第三批：应用列表/创建/编辑/启停/详情；应用凭据创建/退役/撤销；应用接入申请通过/拒绝；资源类型/权限目录登记；角色/绑定/资源 ACL 管理；一次密钥显式展示与不持久化；
- 系统测试：租户隔离矩阵、越权/提权负向用例、并发 grant 创建与 revision 精确递增、最后平台管理员保护、决策/管理审计；
- 管理后台 E2E：管理员 OAuth/PKCE 登录、管理员上下文、用户停用、角色/应用/租户页面主流程；
- ACL 创建/删除与策略版本递增同事务并写审计；角色/绑定变更递增策略版本；
- 真实 PostgreSQL 集成测试覆盖 Runtime 与 Admin API：Principal、角色权限、平台管理员、默认拒绝、批量决策、策略版本、ACL 生命周期、管理员上下文、自定义角色/绑定与权限限制、应用/凭据/目录/接入申请管理、审计查询、平台管理员生命周期、用户与注册审核、租户/成员/邀请管理、authorize 决策审计、并发与隔离。

**M5 进行中：**

- OAuth2/OIDC 一致性补充：HTTP Basic 客户端认证失败返回 `WWW-Authenticate`；覆盖 `unsupported_grant_type`、混合 `response_type`、S256 强制、错误 `code_verifier` 与授权码不可重放、redirect URI 不匹配、Basic client credentials 及 `Cache-Control: no-store`；补充 RFC 8414 `/.well-known/oauth-authorization-server` 与 RFC 6750 `Bearer realm` 挑战；为 OIDF Basic OP 预检补 `prompt=none/login`、`max_age`、discovery 声明及按客户端 `require_pkce` 开关；`scripts/m5-oidf-clients.ps1` 可创建三个静态测试客户端；公开 `oauthcli v0.1.0` 检查匿名 95 项、带凭据 97 项均 0 failed / 0 warnings；本地 OIDF suite 5.3.6 预检完成：Basic OP 35 个模块 0 FAILED（27 PASSED / 0 WARNING / 4 REVIEW / 4 SKIPPED），Config OP 1 个模块 PASSED，结果与遗留项见 `22-M5 OIDF 一致性测试结果`；
- 本地从零启动与验证工具：`first-login.bat`、`dev-up.bat`、`setup-admin-client.bat`、`verify-local.bat`；
- 本地演练：`m5-backup-restore.bat` 备份/恢复、`m5-fault-drill.bat` 数据库故障 fail-closed 与恢复、`m5-perf-smoke.bat` 登录/token/introspection/runtime authorize/soak 性能基线（登录 p95=1.382s、token p95=160.7ms、introspect p95=7.0ms；4×50 单条 authorize p95=10.52ms、principals/resolve p95=5.95ms；单个 batch-100 p95=133.73ms，2 个并发 batch p95=82.85ms，100 条异构 batch（100 个不同 ResourceID）p95=127.90ms；5 分钟 token/introspection soak 95456 轮 0 错误，p95=20.15ms）；batch-100 混合 allow/deny 顺序回归、SMTP 拨号失败/MAIL FROM 451/取消路径已有测试；真实 163 SMTP 465 隐式 TLS 发送成功、错误授权码认证失败、Worker/Outbox 认证失败后保留事件并在认证恢复后重试发布已验证；Outbox Worker 重试与并发 refresh token 兑换（4 并发仅 1 成功，CI 竞态已修复）通过真实数据库集成测试；
- 真实后端 E2E：认证前端 3 个用例、管理后台登录/登出 1 个用例通过；管理后台 E2E 断言 access token 不写入 localStorage/sessionStorage/cookie；
- 前端安全头：`deploy/nginx/lioniam.conf` 参考配置；`m5-csp-smoke.bat` 已验证生产构建在 CSP/XFO/nosniff/Referrer-Policy 下运行 mock E2E（7 passed / 4 skipped）；`m5-nginx-smoke.bat` 在真实 Nginx 1.30.9 上验证了 HSTS/CSP/XFO/nosniff/Referrer-Policy、静态资源长缓存、根重定向与 SPA fallback，生产 TLS/域名仍待部署验证；
- 领域模型加固第一阶段：`Application`、`Tenant`、`User`、`ApplicationRequest` 字段私有化并通过构造/更新方法维护不变量，状态转换集中到聚合，Redirect URI/grant/scope/PKCE/slug 校验进入领域，`ClaimPolicy`/`Branding`/`ProfileClaims`/`CatalogDraft` 改为强类型值对象，移除无业务语义的租户 `settings` 管理入口；新增 `platform/domain` 错误分类、共享 slug 检查和防御性复制工具；identity/auth 自定义错误及 catalog/registration 哨兵错误统一到平台错误模型；迁移 `0016_domain_constraints` 增加数据库检查约束，`platform/response` 统一领域错误映射；后端完整验证通过；
- 第二阶段领域事件与 Outbox：Application 生命周期、AppSecret 创建/退役/撤销、ApplicationRequest 提交/通过/拒绝、User 创建/资料更新/激活/禁用/启用/注销申请、Tenant 创建/更新/禁用/启用记录 Liongo `event.Event` 契约事件，同事务写入 `outbox_events`；Worker 使用 `FOR UPDATE SKIP LOCKED` 与领取租约安全并发消费，幂等投影到 `domain_event_history` 领域事件历史读模型；Worker 按保留期清理已发布 Outbox 事件和历史事件，后端 `/metrics` 暴露 Outbox 积压与租约指标；新增支持事件类型过滤/分页的应用与申请事件历史 API、通用领域事件历史 API，管理后台应用事件历史 Tab 支持过滤和分页；迁移 `0017_application_event_history`、`0018_outbox_claim_lease`、`0019_domain_event_history`；
- 依赖安全加固：Go 工具链升级到 1.26.12、`golang.org/x/net` 升级到 v0.64.0 后 `govulncheck ./...` 无漏洞；`gosec` 退出码 0；前端 `react-router-dom` 升级到 7.18.5 后 `pnpm audit`（含 devDependencies）无已知漏洞；
- 日志脱敏：access log 集成测试断言不含密码、session token、client secret、access token；
- 待完成：官方 hosted OpenID Foundation 认证（本地预检已完成）、独立第三方渗透测试、生产 TLS/域名/密钥恢复与完整灾备、目标硬件压测、首个试点应用验收；安全评审、内部授权测试与试点清单见项目文档 `17`/`18`/`20`/`22`。

**远端 CI 对 `ed43a8d`（及文档提交 `d34292f`）已全绿（用户确认）；最新代码提交 `f28db84` 待重跑 CI。M5 正式发布门禁仍受官方 hosted 认证、独立第三方渗透测试与试点应用验收阻塞；本地 OIDF Basic OP/Config OP 预检已无 FAILED。**

## 验证记录

一键验证（仓库根目录）：

```powershell
.\verify-local.bat
```

脚本会自动运行后端测试/race/vet/build、临时 PostgreSQL 集成测试、SDK 测试和前端 lint/typecheck/build/E2E。说明见 [15-本地验证一页通](<C:/doc-workspace/lioniam/15-本地验证一页通.md>)。

- `go test ./...`、`go vet ./...`、`go build ./...` 通过；
- 迁移在临时 PostgreSQL 18 实例上执行 `up → down → up` 通过（CI 门禁使用 PostgreSQL 16）；
- `pnpm lint`、`pnpm -r typecheck`、`pnpm -r build` 通过；
- 真实 PostgreSQL OAuth 集成测试（授权码 + PKCE、令牌、刷新轮换/复用、Client Credentials、自省、撤销、UserInfo、Logout、JWKS、redirect/PKCE/response_type/scope 负向用例）通过；
- 真实 PostgreSQL 应用接入集成测试（申请→审批/拒绝、禁止自审、资源类型/权限目录、secret 创建/退役/撤销、审计事件）通过；
- 签名密钥轮换集成测试（register→activate→JWKS 多密钥→签名新 kid→retire 后旧 kid 不可校验）通过；
- `pnpm test:e2e` 7 passed + 4 skipped（认证前端 mock、`iam-admin` 登录与后台主流程）；真实后端 E2E 需配置环境后执行；
- 真实后端认证 E2E 3 passed（登录/登出、注册/忘记密码、邀请激活）；
- Outbox 加密验证：邮件事件仅含 `text_ciphertext`，Worker 用同一密钥解密并成功发布（2/2 published，0 error）；
- Runtime/Admin 集成测试（Principal、角色权限、平台管理员、默认拒绝、批量、策略版本、资源 ACL；管理员上下文、角色/绑定管理与权限限制；管理 ACL；应用创建/更新/启停、凭据生命周期、目录登记、接入申请审批/拒绝；审计查询与平台管理员授予/撤销；用户启停与注册审核/跨租户拒绝；租户创建/更新、成员添加/角色替换/移除、邀请创建/撤销；authorize 决策审计）通过；
- Go SDK 独立模块 `go vet ./...`、`go test -race ./...` 通过；
- `web/admin` typecheck/build/lint 通过；管理员登录与主流程 E2E 通过（6 passed，4 个真实后端用例按环境跳过）；
- 远端 CI 对 `ed43a8d`（及文档提交 `d34292f`）已确认全绿；最新代码提交 `f28db84` 待重跑确认；
- OIDF 本地预检：Basic OP 35 个模块 0 FAILED（27 PASSED / 0 WARNING / 4 REVIEW / 4 SKIPPED），Config OP 1 个 PASSED；`auth_time` 一致性、request object 拒绝、授权码复用撤销、UserInfo POST body、ACR、email claim 策略、客户端 claim mapper、claims 参数白名单、标准 profile claims、管理后台 claim policy/用户资料 UI 与 PKCE 开关均有回归测试；迁移 `0015_user_profile_claims` 完成完整 up/down/up；`gosec`/`govulncheck` 通过。
- 本地配置样例见 `deploy/config.example.env`。
