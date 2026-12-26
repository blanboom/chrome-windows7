# chrome-windows7

[English README](README.en.md)

把 **Google 官方 Chrome（159.0.8154.113 x64）** 移植到 Windows 7 SP1 x64 的兼容层工程。

## 原则

- 基于 **Google 官方二进制**（非 Chromium 源码构建）。Chrome 本体需自行从 Google 获取，本仓库**不包含任何 Chrome 二进制**，也不包含任何微软系统文件
- **零 VxKex**——兼容层完全自研实现
- 与原版 Chrome **同结构**：不新增 wrapper/launcher，不改变启动方式，所有兼容文件只存在于 Chrome 安装目录内，**零 System32 写入**

## 当前状态（2026-12-26，r6）

已在 QEMU 虚拟机和真机规格审计下完成端到端验证：

- **多进程架构完整**：浏览器/GPU/渲染器进程全部运行，启动参数无 `--no-sandbox`，沙箱正常工作
- **硬件加速图形**：WebGL/WebGL2 经 ANGLE 硬件渲染（真机 NVIDIA 472/474 系驱动即可；QEMU 经 gpu-mesh 转发至宿主显卡验证）
- **App-Bound Cookie 加密**：经 Elevation Service 正常工作（`APPB` 密钥），与 Win10+ 行为一致
- **视频解码**：FFmpeg 软件解码可用（H.264/VP9）；chrome://gpu 报告硬件加速能力
- **按设计禁用**：WebGPU 与 WebNN（Win7 无 D3D12/WinML 运行时，强行启用会导致 GPU 进程崩溃熔断，spec 决定放弃）；DCOMP（Win8+ 平台组件，不存在替代）
- **浏览器体验**：Aero 边框/圆角/缩放正常，无 1px 标题栏线，登录与扩展持久化，OSCrypt v20

## 仓库结构

```
src/            自研兼容层全部源码
  cw7/          w7k32/w7u32/w7bp 等代理 DLL 源码与二进制补丁脚本
  installer/    安装器构建管线（build.py、setup.cc、静态门禁 gates.py）
  win7-fix/     通用 Win7 API 补全实现
artifacts/      自研构建产物（预编译代理 DLL 与导出定义）
  proxies/      w7*.dll 代理 + api-ms-* 契约存根
tools/          序数表、验证 harness
gpu-mesh-patches/  gpu-mesh 远程 vulkan 驱动的全部补丁（git format-patch 系列，含应用说明）
docs/           交接文档与验证截图
```

## 构建单文件离线安装器

**Linux**：Python 3.11+、Zig 0.13、mingw-w64、p7zip、`pefile`。

```bash
pip install pefile
python src/installer/build.py /path/to/ChromeStandaloneSetup64.exe /path/to/ChromeWin7Setup.exe
```

**Windows**：Python 3.11+、w64devkit（g++/windres）、makecab、7-Zip、Zig 0.13、pefile、pywin32，确保 `7z`、`zig`、`g++`、`windres`、`makecab` 在 PATH 中。

```powershell
python -m pip install pefile pywin32
python src/installer/build.py C:\Packages\ChromeStandaloneSetup64.exe C:\Packages\ChromeWin7Setup.exe
```

构建脚本核对固定版本官方安装器的 SHA-256，下载固定修订版的 Chromium 开源 mini_installer 与许可证，编译外层安装器与自研 Win7 setup 逻辑。浏览器载荷来自官方 EXE，构建时重写 PE 版本号与导入表（原 Authenticode 签名随之失效，属预期）。安装包排除 MSI 与 Google Update。

构建产物静态门禁（`src/installer/gates.py`）：全部 PE 版本 ≤ 6.1、零 api-ms 残留、零自转发、对照 Win7 导出表零缺失函数、无 NOP 滑板、正确 CheckSum——任一违规构建即失败。

## 安装与卸载

需要管理员权限。运行生成的 EXE，或加 `--silent` 静默安装。

- 安装器等待已运行的 Chrome 退出，停止并重新注册 GoogleChromeElevationService
- 兼容层所需的系统文件副本（`version.dll`、`bcryptprimitives.dll`）在安装时**从目标机自身 System32 提取**，不随包分发
- 卸载：通过"程序和功能"，或运行 `Application\Installer\setup.exe --uninstall --silent`

## QEMU 远程显卡验证（实验设施）

本项目的硬件加速验证不依赖真机：QEMU Win7 客体通过 [gpu-mesh](gpu-mesh-patches/) 远程 vulkan 驱动把图形调用转发到宿主 NVIDIA 显卡。补丁以 format-patch 系列存档在 `gpu-mesh-patches/`，含基线 commit 与 `git am` 应用说明。mesh 环境下安装器额外注入 vulkan 系启动参数（虚拟显示适配器被 Chrome 全量拉黑）；**真机不存在 mesh server，启动命令行与原版完全一致**。

## 法律说明

- 本仓库不包含任何 Google Chrome 二进制。Chrome 是 Google LLC 的商标与版权所有物
- 本仓库不包含任何微软 Windows 系统文件。安装时所需的少量系统文件副本来自用户目标机自身
- 兼容层代码为独立实现的干净工程
- 本项目仅供学习研究。构建出的修改版 Chrome 二进制**不可再分发**——Google Chrome 的最终用户许可协议禁止修改与再分发
