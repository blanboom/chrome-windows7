# chrome-windows7

把 **Google 官方最新版 Chrome（159.0.8154.59 x64）**移植到 Windows 7 SP1 x64 的兼容层工程。

原则：

- 基于 **Google 官方二进制**（非 Chromium 源码构建），Chrome 本体需自行从 Google 官网下载，本仓库**不包含任何 Chrome 二进制**
- **零 VxKex**——兼容层完全自研实现
- 所有兼容文件最终安装在 Chrome 安装目录内，不依赖外部软件

## 当前状态（2026-12-13）

在 Windows Server 2022 宿主上用 QEMU 启动 Win7 SP1 x64 + KB2670838。安装包来自 Google Chrome 159.0.8154.59 x64 独立离线 EXE。当前为实验版。

- 桌面窗口可显示地址栏、网页文字和图像。使用 Win7 User-Agent 和软件窗口合成，浏览器启动时保留用户显式传入的选项。
- 默认使用独立的 `%LOCALAPPDATA%\Google\ChromeWin7\User Data`，避免升级旧版 Chrome 的个人资料。显式指定 `--user-data-dir` 时使用指定目录。
- 实测多进程浏览器和渲染器运行，启动参数中无 `--no-sandbox`。Win7 缺少 AppContainer，完整的现代沙箱隔离尚未验证。
- HTTPS、DOM、JavaScript 和测试 Cookie 重启后读回通过。H.264 和 VP9 测试片能解码并回读像素。DevTools 分别报告 FFmpegVideoDecoder 和 VpxVideoDecoder，两者均为软件解码。
- WebGL 2 随机着色器回读通过。独立的 QEMU 实验通过 Vulkan 转发到宿主 Tesla T4，桌面仍为软件合成。未验证 PCI 直通和硬件视频解码。
- WebGPU 请求适配器失败，Windows Dawn 路径从 ANGLE Vulkan 取不到 D3D11 设备。Google 登录页可打开，登录、Glic 对话和本地模型推理尚未通过。

早期的调试记录见 [docs/HANDOFF.md](docs/HANDOFF.md)。下方是当前构建入口。

## 仓库结构

```
src/            自研兼容层全部源码（cw7impl.c、代理 DLL 生成/构建、序数重排、安装脚本）
artifacts/      自研构建产物（构建脚本会重新编译修改过的 DLL）
  proxies/      w7k32/w7w32/... 12 个代理 + apiset 存根 + ncrypt/bcryptprimitives 等
tools/          二进制补丁脚本、ws2 序数表、验证 harness
docs/           交接文档与验证截图
```

## 构建单文件离线安装器

在 Windows 上安装 Python 3.11+、7-Zip、Zig 0.13、w64devkit 和 Windows makecab，确保 `7z`、`zig`、`g++`、`windres`、`makecab` 可从 PATH 调用。准备 Google 官方 x64 独立离线 EXE，构建脚本会核对固定版本的 SHA-256。

```powershell
python -m pip install pefile pywin32
python src/installer/build.py C:\Packages\ChromeStandaloneSetup64.exe C:\Packages\ChromeWin7Setup.exe
```

构建时下载固定修订版的 Chromium 开源 mini_installer 和许可证，编译外层及自研 Win7 setup。浏览器载荷来自官方 EXE，修改 PE 版本和导入表后原签名失效。安装包排除 MSI 和 Google Update，安装时使用 Windows 自带的 CAB 解压。

安装需要管理员权限。运行生成的 EXE，或加 `--silent` 静默安装。在 Win7 的“默认程序”中选择 Google Chrome (Windows 7)。通过“程序和功能”卸载，或运行安装目录下的 `Application\Installer\setup.exe --uninstall --silent`。卸载程序自身在重启后清理。

## 图形复测

打开 `tools/validation/graphics.html`。页面分别执行 WebGL 2 和 WebGPU 绘制与像素回读，结果写入 `window.graphicsResults`，两项均通过才显示 PASS。WebGL 2 在 (652, 24) 处应读到 `[seed, 163, 191, 255]`。核对渲染器和服务端提交记录来确认 T4 路径。

远程 T4 实验使用 [gpu-mesh 6e8f92c](https://github.com/rover-001/gpu-mesh/tree/6e8f92cf50d4098179854c2670aad0814ecb341d)。在该仓库应用 `tools/validation/gpu-mesh.patch` 后用 `cargo build --locked -p vkremote-server -p vkremote-icd` 同步构建两端，补丁更改了线协议。测试服务在宿主以 `--bind 127.0.0.1 --gpu-index 0` 运行。运行 `python tools/validation/stage-vulkan.py <vkremote_icd.dll 路径> <输出目录>` 生成 Win7 测试用 ICD、兼容库和 vk.json，将目录整体复制进客体的 `C:/vk`，其他位置需在生成时指定 `--guest-dir`。客体设置 `VKREMOTE_SERVER=10.0.2.2:50051` 和指向 ICD JSON 的 `VK_DRIVER_FILES`、`VK_ICD_FILENAMES`，从交互桌面用 `--use-angle=vulkan --ignore-gpu-blocklist` 启动。远程驱动和服务仅用于实验，另行部署。

## 法律说明

本仓库不包含任何 Google Chrome 二进制文件。Chrome 是 Google LLC 的商标与版权所有物。
兼容层代码为独立实现的干净工程。
