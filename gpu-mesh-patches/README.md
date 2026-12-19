# gpu-mesh Win7 patch series

gpu-mesh (Vulkan remoting: Win7 guest → host NVIDIA GPU) lives upstream at
`rover-001/gpu-mesh`, which this project cannot push to. This directory
archives the complete Win7 graphics-stack work as a patch series, applied on
top of upstream commit `6e8f92cf50d4098179854c2670aad0814ecb341d`
("Load vkremote server token from environment instead of hardcoding it").

Apply with:

    git clone <gpu-mesh upstream> && cd gpu-mesh
    git checkout 6e8f92cf50d4098179854c2670aad0814ecb341d
    git am /path/to/gpu-mesh-patches/*.patch

## What the series contains

- **0001** Windows 7 / DXVK Vulkan remoting baseline support
- **0002** Descriptor lifetime and wire ordering fixes
- **0003** Win7 ICD loading: safe stderr, verbose request errors, Win32 memory
  handle exports
- **0004** gethostname patch length fix (13-byte exact fit)
- **0005** VK_KHR_dynamic_rendering + VK_KHR_synchronization2 wire support
  (required by Dawn WebGPU and Skia Graphite)
- **0006** Instance/device creation entry-point instrumentation
- **0007** Win8+/Win10+ symbols provided in-crate — fixes the silent "hang"
  of every rust-windows-gnu cdylib on Win7 (missing imports pop a modal
  Entry-Point-Not-Found dialog that non-interactive processes can never
  dismiss)
- **0008** Widen hardcoded image format properties — unbreaks ANGLE/Skia
  format selection (viz compositor crash-loop fix)
- **0009** Win32 external-memory sharing emulation within a process —
  chrome's shared-image backing for WebGL/WebGPU canvases
- **0010** External semaphore/fence Win32 emulation + server single-device
  sharing — cross-context GPU synchronization for compositing
- **0011** Forward format property queries to the real physical device
  (with hardcoded fallback for old servers)

With the full series, stock Chrome on Win7 achieves hardware-accelerated
WebGL2, WebGPU (compute + canvas) and WebNN-GPU through ANGLE/Dawn riding
the mesh onto the host GPU; chrome://gpu reports all-green except
platform-absent items. Verified end-to-end in QEMU Win7 + NVIDIA T4.
