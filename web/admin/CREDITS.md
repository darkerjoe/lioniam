# Credits and third-party notices

LionUI 是独立的 React / Ant Design 实现。以下项目影响了 LionUI 的布局思路或作为依赖被使用，在此致谢并声明关系。

## AdminLTE 2

- 项目：AdminLTE 2（2.4.8），作者 Abdullah Almsaeed
- 许可：MIT
- 地址：https://adminlte.io / https://github.com/ColorlibHQ/AdminLTE
- 关系：LionUI 的**布局结构、导航信息架构、以及蓝皮肤的配色与尺寸参数**参考了 AdminLTE 2。为满足 WCAG AA 对比度，LionUI 将蓝皮肤主色从 `#3c8dbc` 略微压暗为 `#2f7ca3`，布局尺寸保持原值（侧栏 230px / 收起 50px / 顶栏 50px）。LionUI 未复制 AdminLTE 的 Less/CSS 源码、JavaScript 脚本、演示页面或图片资源；LionUI 与 AdminLTE 项目及其维护者没有隶属、合作或背书关系。
- 原始许可全文保留在 AdminLTE 仓库中；如后续有文件实际引用了其代码或样式，必须在该文件或本文件中单独注明出处。

## Ant Design

- 项目：Ant Design（antd）与 @ant-design/icons，© Ant Group
- 许可：MIT
- 地址：https://ant.design
- 关系：antd 是 LionUI 的运行时依赖与组件实现。LionUI 不包含、也不代表 Ant Design；LionUI 的产品名、组件名和包名均不使用 “Ant” 标识。应用依赖中应保留 antd 的许可声明。

## Source Sans Pro

- 字体：Source Sans Pro，© Adobe
- 许可：SIL Open Font License 1.1
- 引入方式：通过 `@fontsource/source-sans-pro` 在应用侧本地打包（见 `examples/starter/src/main.tsx`）。
- 地址：https://fonts.adobe.com/fonts/source-sans-pro

## 字体与图标

LionUI 不在包内分发 AdminLTE 的演示图片、品牌 logo 或第三方头像。starter 中的 logo “L” 与数据均为占位内容，正式项目应替换为自己的品牌资产。
