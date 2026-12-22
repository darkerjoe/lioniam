# admin

这是由 LionUI starter 导出的独立项目（2026-12-21）。

- UI 预设：`@dmt/lionui-react`，来自 `vendor/dmt-lionui-react-0.1.0.tgz`
- 不依赖 LionUI monorepo，可直接安装依赖并开发
- 可选示例：`/orders-pro` 使用精确锁定的 `@ant-design/pro-components@3.0.0`

## 启动

```bash
corepack enable
pnpm install
pnpm dev
```

常用命令：

| 命令 | 作用 |
| --- | --- |
| `pnpm dev` | 启动开发服务器（5180 端口） |
| `pnpm build` | 生产构建 |
| `pnpm typecheck` | TypeScript 检查 |
| `pnpm preview` | 本地预览构建产物（5181 端口） |

## 升级 LionUI

在 LionUI 仓库重新执行 `pnpm export:starter <新目录>`，或替换 `vendor/` 中的 tarball 并更新 `package.json` 的 `file:` 路径。
