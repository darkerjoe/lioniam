# LionIAM 管理后台（web/admin）

基于 LionUI `export:starter` 导出的独立项目，已按 LionIAM 路由与菜单改造；当前使用 LionUI v0.2.0（侧栏用户面板、可收放菜单与侧栏搜索、顶栏用户菜单、5 套皮肤与主题切换）：

- 构建基路径：`/admin/`
- 路由与菜单：总览、用户、注册审核、租户、应用、角色与授权、审计
- UI 依赖：`@dmt/lionui-react`（`vendor/dmt-lionui-react-0.2.0.tgz`）、Ant Design 6
- OAuth 登录壳：`iam-admin` 公开客户端、授权码 + PKCE、`redirect_uri=/admin/oauth/callback`、access token 仅保存于页面内存
- `/v1/admin/*` 业务管理接口尚未实现（M4）

## 启动

> 本项目的 `.npmrc` 已设置 `package-import-method=copy`，避免 pnpm 在 Windows 上使用硬链接导入 `esbuild.exe` 时继承异常 ACL。若依赖已装好且能正常启动，不需要为此重新安装。

在仓库 `web/` 目录执行：

```powershell
pnpm install
pnpm --filter @lioniam/admin dev       # http://127.0.0.1:5180/admin/dashboard
pnpm --filter @lioniam/admin build
pnpm --filter @lioniam/admin typecheck
```

首次启动前，在仓库根目录创建或复用管理客户端：

```powershell
go run ./cmd/lioniam-admin ensure-admin-client
```

把输出的 `VITE_IAM_ADMIN_CLIENT_ID=<client_id>` 写入 `web/admin/.env.local`（不提交）。Vite 开发代理默认指向 `http://127.0.0.1:8080`，可通过 `LIONIAM_BACKEND_URL` 覆盖。打开 `/admin/dashboard` 后会跳转认证前端登录；登录态以 IAM 会话 Cookie 为准，access token 只保存在当前页面内存中，刷新页面会重新走 SSO 授权码流程。

## OAuth 客户端配置

`ensure-admin-client` 默认创建 public 客户端：

- slug：`iam-admin`
- redirect URI：`http://127.0.0.1:5180/admin/oauth/callback`
- post logout redirect URI：`http://127.0.0.1:5180/admin/`
- grant_types：`authorization_code`
- scopes：`openid profile iam.runtime iam.admin`
- token endpoint auth method：`none`

生产环境请使用实际管理后台域名重新运行 `ensure-admin-client -redirect-uri ... -post-logout-uri ...` 或在 Admin API 中维护。

## 升级 LionUI

在 LionUI 仓库重新执行 `pnpm export:starter <临时目录>`，对比并替换 `vendor/` 中的 tarball、更新 `package.json` 的 `file:` 路径；不要修改 LionUI 库源码。

## 设计说明

- 方向：克制的企业身份治理控制台；使用 LionUI 既有蓝色体系与中性表面，不引入额外装饰色。
- 安全边界：权限以服务端为准；access token 只在内存中保存，不写入 `localStorage`/`sessionStorage`；`sessionStorage` 仅保存一次性 PKCE verifier/state/nonce；页面刷新后通过 IAM 会话 Cookie 静默重新授权。
- 当前业务页面仍为占位，管理数据接入在 M4。
