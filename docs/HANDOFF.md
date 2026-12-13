# 技术交接文档 — Chrome 159 移植 Win7

> 状态时间：2026-12-13。本文档是继续攻坚所需的全部知识。

## 1. 架构

```
chrome.exe / chrome.dll (Google 官方二进制)
    │  导入表模块名补丁: kernel32.dll→w7k32.dll, ws2_32.dll→w7w32.dll, user32→w7u32 等 12 个
    ▼
w7*.dll 代理层 (zig cc -nostdlib 构建)
    │  大部分函数直接转发系统 DLL；win8+ 缺失函数由 cw7impl.c 自研实现
    ▼
version.dll (app-local shim, 每个进程最先加载)
       版本伪装(win10) + GetProcAddress 钩子 + cmdline 隐形注入 + verorig.dll 转发
```

- 构建管线：`src/cw7/gen-and-build.py`（生成 .def 并 zig 编译 12 个代理）→ `src/cw7/patch-ordinals.py`（重写 w7w32 EAT 序数槽）
- zig 构建 EXE 必须用 `-nostdlib -lkernel32 -Wl,-e,WinMainCRTStartup -Wl,--subsystem,windows` + `int _tls_index;`，否则静默不运行（UCRT apiset 在 win7 不存在）
- **兼容层必须按真实 OS 门控**（`cw7_on_win7()` 读 KUSER_SHARED_DATA）：变通逻辑在 win10+ 上反而破坏原生语义

## 2. chrome.dll 机器码补丁清单（基线 = 官方 159.0.8154.59 x64）

| 位置 | 补丁 | 作用 |
|---|---|---|
| fileoff 0x24f6b1b | 6×0x90 | job object 绕过（恒走成功路径；注意 patched12 的恒跳错误路径语义是错的） |
| rva 0xe590e9 | 2×0x90 | 内联 GS 预检查 jne（可能不必要） |
| rva 0xe59055 | 6×0x90 | **关键**：分布式 fail-closed 验证网络的致命陷阱 jne——`cmp byte [r14],0; jne 0xe5910a`，[r14] 是 mojo 句柄封送失败的布尔值，非内存损坏。NOP 后 910a int3 归零 |
| chrome.exe fileoff 0x303b74 | verifier 检查 b00190 | chrome.exe 启动校验检查 verifier.dll（win7 不存在）→ 渲染器以 0x1b62 自杀。patch 后沙箱渲染器存活 |

当前成品 = `tmp/chrome-patched16.dll`（在开发机上）；正确的 chrome.exe = `tmp/chrome-pkg-patched.exe`。

## 3. 已修复的根因（按时间序）

1. ws2_32 序数导入——chrome 按 win10 序数导入 1-23/57/111/115（跨版本稳定，实际兼容）
2. **ws2 纯名称导出被压毁（DNS -137 总根因）**：win7 ws2_32 中 getaddrinfo/freeaddrinfo/getnameinfo 是无序数纯名称导出，patch-ordinals.py 溢出逻辑把它们压进同一槽位指向垃圾代码 → chrome 系统 DNS 解析全灭 ERR_NAME_NOT_RESOLVED。修复：名称-only 导出分配到 MAXORD+2 起独立槽位。**这是整个移植最重要的单行修复**
3. NTSTATUS-as-BOOL（InitializeCriticalSectionEx Rtl 转发把 0=成功当 FALSE）→ 临界区初始化全灭
4. 进程属性翻译层（win8+ mitigation policy 属性在 win7 被拒绝导致句柄继承丢失）
5. 空 DACL 语义差异（chromium 用空 DACL 实现共享内存不可重开，win7 连创建者都拒绝）
6. NtQueryObject 查授权判定写探测（probero）实现 win10 只读强制仿真
7. version.dll shim 的 GetProcAddress 钩子误提供 VirtualAlloc2 → v8 被骗进 win10 占位符路径必死（数月"渲染器不提交"的总根因）
8. EAT 补丁宽度错误内存破坏（大量灵异崩溃源头）
9. SEC_IMAGE_NO_EXECUTE 剥离
10. NetworkServiceInProcess2 feature（二进制里是 2 结尾）消除网络服务崩溃循环

## 4. 当前验证证据

- CDP 实测（ssh direct-tcpip 隧道）：`document.title="Example Domain"`, readyState complete
- netlog：HOST_RESOLVER_SYSTEM_TASK 21/21 成功、TCP_CONNECT 38 ok、SSL 24 握手成功、google.com 34/34 请求完成
- QEMU screendump 视觉证据（见 docs/*.png）：交互桌面窗口标题正确
- 关键排障工具：`--log-net-log` + HOST_RESOLVER/DNS_CONFIG 事件；QEMU monitor `screendump`；schtasks XML `/it` 交互会话启动（wmic 启动在 session 0 无窗口）；CDP Host 头必须 `127.0.0.1`

## 5. 已知未解决问题（攻坚顺序）

### P0 — 窗口客户区无像素（视觉合成）
- 窗口框架出现、页面加载完成（标题正确），客户区透明/纯白
- `--in-process-gpu` 后 viz 部分运行（白底而非透明）——合成器起来了但内容帧没到
- 根因方向 1：DirectComposition 是 win8+ 专有，`--disable-direct-composition` 单独无效；viz 输出表面选择逻辑需要强制走 `SoftwareOutputDeviceWin`（二进制中存在 `SoftwareOutputDeviceWinProxy::Draw`）
- 根因方向 2：`VALIDATION_ERROR_UNEXPECTED_INVALID_HANDLE (invalid field 1)` + `Message rejected by interface gpu.mojom.GpuChannel`——mojo 跨进程句柄传输在某些消息里是无效句柄，渲染器帧提交不到 viz
- chrome.dll 只从 ntdll 静态导入 14 个函数（无 dup/section）；跨进程句柄走 kernel32 DuplicateHandle 或动态 NtDuplicateObject——dup 日志在最新运行中为零，说明要么走 ntdll 直调要么时机未到
- 注意：`--disable-gpu` 下 chrome 在 win7 **能活**（之前"0 进程"是计数时机假象）

### P1 — CDP eval 不稳定
- 跨站导航触发站点隔离渲染器置换，旧 target 的 ws 求值挂起——**必须重新枚举 target 再连**
- 重站点（google.com）渲染器主线程长阻塞——但宿主机实验证明纯净 chrome 在无显示环境也有同样现象，部分属环境噪音

### P2 — 打包
- 目标：单 exe = 开源 mini_installer 形态，内含最终产物，官方一致安装体验
- 需注入的隐形 flags（version.dll shim cmdline 注入，保持图标裸参数）：`--enable-features=NetworkServiceInProcess2`（+待定合成相关）
- 尚待验证：Google 登录流程、cookie 加密（App-Bound）、默认浏览器注册、单图标无残留

### 环境性限制（非兼容层缺陷）
- QEMU 无 GPU：WebGL/WebGPU 无法验证；GPU 进程依赖 EGL 会死——真机 win7 待验证
- 93.184.215.14（example.com 经典 IP）在 AWS 网络不可达——测试要用真实 DNS 解析结果

## 6. 关键基础设施（tools/validation）

- `vmlaunch3.py <url> <extra-flags>`：schtasks XML 交互会话启动 chrome
- `vmscreendump.py`：QEMU monitor screendump → png
- `cdpfinal.py`：target-swap 感知的 CDP 验证矩阵
- `vmprobe8/9.py`：netlog 捕获 harness
- CDP 通过 paramiko `direct-tcpip` 隧道访问（hostfwd 无法到 127.0.0.1 绑定）

## 7. VM

- 镜像：win7-x64-finaltest.qcow2（win7 SP1 x64 + Platform Update）
- ssh 127.0.0.1:11022 IEUser/Passw0rd!
- QEMU 启动参数见 README 或会话记录；`-display none` 但 screendump 仍可用
