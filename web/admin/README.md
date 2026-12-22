# LionIAM 管理后台（web/admin）

基于 LionUI v0.1.0 `export:starter` 导出的独立项目，已按 LionIAM 路由与菜单改造：

- 构建基路径：`/admin/`
- 页面骨架：总览、用户、注册审核、租户、应用、角色与授权、审计、OAuth 回调占位
- UI 依赖：`@dmt/lionui-react`（`vendor/dmt-lionui-react-0.1.0.tgz`）、Ant Design 6
- 当前为 M1 工程骨架，尚未接入 OAuth 登录与 `/v1/admin/*` API

## 启动

在仓库 `web/` 目录执行：

```powershell
pnpm install
pnpm --filter @lioniam/admin dev       # http://127.0.0.1:5180/admin/dashboard
pnpm --filter @lioniam/admin build
pnpm --filter @lioniam/admin typecheck
```

## 升级 LionUI

在 LionUI 仓库重新执行 `pnpm export:starter <临时目录>`，对比并替换 `vendor/` 中的 tarball、更新 `package.json` 的 `file:` 路径；不要修改 LionUI 库源码。

## 设计说明

- 方向：克制的企业身份治理控制台；使用 LionUI 既有蓝色体系与中性表面，不引入额外装饰色。
- 安全边界：权限以服务端为准；当前骨架不包含真实登录态、令牌或业务数据。
