# gpu-mesh Windows 7 Vulkan ICD 验证成果

本目录包含使 gpu-mesh vkremote ICD 在 Windows 7 上完整工作的全部补丁与工具。
按用户要求：不建 gpu-mesh fork，全部以工具 patch 形式存放于本仓库。

## 内容

- `gpu-mesh.patch` — 完整合并 diff（上游 6e8f92c → 全部 4 个修复 commit）
- `gpu-mesh-patches/0001..0004` — 逐 commit format-patch 序列：
  1. `0001` Windows 7 DXVK Vulkan remoting 支持（icd/server/wire 主体）
  2. `0002` descriptor lifetime 与 wire 顺序修复
  3. `0003` Win7 ICD 加载修复：GUI 进程 stderr 重定向到 NUL、verbose 请求错误、Win32 memory handle 导出
  4. `0004` gethostname 补丁长度修正
- `patch_win7_icd.py` — 二进制等长补丁工具（见下）

## 现代 Rust 工具链二进制在 Win7 的加载修复

当前 Rust/MinGW 工具链编译的所有二进制硬导入 3 个 Win8+ 符号，
Win7 上加载即触发 csrss hard-error（且 csrss 弹窗串行化，一个未关弹窗
会让后续所有进程无声卡死——这是调试中发现的最重要的系统级事实）：

| 导入 | Win7 替代 | 补丁方式 |
|---|---|---|
| `bcryptprimitives.dll!ProcessPrng` | `w7bcryptprimitiv.dll` shim | 等长 DLL 名替换（均 20 字符） |
| `kernel32!GetSystemTimePreciseAsFileTime` | `GetSystemTimeAsFileTime` | 名称截短+null 填充（等长） |
| `ws2_32!GetHostNameW` | `gethostname`（Win7 连 GetHostNameA 都没有） | 名称替换+null 填充（等长 13 字节） |

用法：`python3 patch_win7_icd.py <src.dll> <dst.dll>`

辅助系统配置：`HKLM\SYSTEM\CurrentControlSet\Control\Windows ErrorMode=2`
禁止 hard-error 弹窗，缺导入立即返回错误码而不是产生僵尸弹窗。

## 验证结果（QEMU Win7 + Tesla T4）

- icd `LoadLibrary` 成功，`vk_icdGetInstanceProcAddr` 可解析
- rex 全链路：instance/device/swapchain/命令缓冲/管线创建全部成功
- `QueuePresent` 持续出帧，终端实际可用（PowerShell 命令执行验证）
- 同版本 icd+server 配对无 wire 反序列化错误（旧 icd 的 DeserializeBadOption
  证实为版本错配——旧二进制与新 server 的 enum 布局不一致，非协议 bug）

## 已知遗留（不在本次交付范围）

- rex UI 线程在分屏/密集输入时死锁——win7 兼容层深度 bug，与 gpu-mesh 无关
- chrome shim 内存损坏——高负载下随机崩溃
