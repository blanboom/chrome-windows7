# chrome-windows7

把 **Google 官方最新版 Chrome（159.0.8154.59 x64）**移植到 Windows 7 SP1 x64 的兼容层工程。

原则：

- 基于 **Google 官方二进制**（非 Chromium 源码构建），Chrome 本体需自行从 Google 官网下载，本仓库**不包含任何 Chrome 二进制**
- **零 VxKex**——兼容层完全自研实现
- 所有兼容文件最终安装在 Chrome 安装目录内，不依赖外部软件

## 当前状态（2026-12-13）

**已打通（QEMU Win7 SP1+PU 实测）**：

- 沙箱渲染进程在 Win7 存活（无 `--no-sandbox`）
- 真实 HTTPS 网站导航提交成功（example.com 完整加载，title/DOM/JS 正确）
- 网络栈完全健康：DNS 解析、TCP 连接、TLS 握手、google.com 全部 34 个请求完成
- 浏览器窗口真实出现在交互桌面，标题栏正确显示页面标题

**未解决**：

- **窗口客户区不输出像素**——Chrome 159 合成输出走 DirectComposition（Win8+ 专有），Win7 无此内核能力，需强制走 `SoftwareOutputDeviceWin`（GDI 软件输出）路径，攻坚中
- QEMU 无 GPU 环境导致 WebGL/WebGPU 无法验证（环境问题，非兼容层缺陷）
- 打包为官方形态单 exe 安装器（mini_installer 路线）尚未完成

详见 [docs/HANDOFF.md](docs/HANDOFF.md)——含完整技术细节、补丁清单、验证证据与下一步方向。

## 仓库结构

```
src/            自研兼容层全部源码（cw7impl.c、代理 DLL 生成/构建、序数重排、安装脚本）
artifacts/      自研构建产物（代理 DLL——非 Chrome 文件，可直接使用）
  proxies/      w7k32/w7w32/... 12 个代理 + apiset 存根 + ncrypt/bcryptprimitives 等
tools/          二进制补丁脚本、ws2 序数表、验证 harness
docs/           交接文档与验证截图
```

## 快速开始

1. 从 Google 官网下载 Chrome 159.0.8154.59 x64 离线安装包
2. 按 docs/HANDOFF.md 的管线：解包 → 导入表模块名重定向补丁 → 应用机器码补丁 → 部署代理 DLL
3. 或直接使用 artifacts/proxies 中已构建的兼容层 DLL

## 法律说明

本仓库不包含任何 Google Chrome 二进制文件。Chrome 是 Google LLC 的商标与版权所有物。
兼容层代码为独立实现的干净工程。
