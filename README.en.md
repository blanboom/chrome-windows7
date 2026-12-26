# chrome-windows7

[中文 README](README.md)

A compatibility-layer project that ports **official Google Chrome (159.0.8154.113 x64)** to Windows 7 SP1 x64.

## Principles

- Built on **official Google binaries** (not a Chromium source build). You must obtain Chrome itself from Google — this repository contains **no Chrome binaries** and no Microsoft system files
- **Zero VxKex** — the compatibility layer is entirely self-implemented
- **Same structure as stock Chrome**: no wrappers or launchers added, no changes to how the browser starts, all compatibility files live inside the Chrome install directory only — **zero writes to System32**

## Current status (2026-12-26, r6)

End-to-end verified in QEMU virtual machines and against real-machine spec audits:

- **Full multi-process architecture**: browser/GPU/renderer processes all run, no `--no-sandbox` on the command line, sandbox working
- **Hardware-accelerated graphics**: WebGL/WebGL2 rendered through ANGLE on real hardware (NVIDIA 472/474-series drivers suffice on real machines; verified in QEMU via gpu-mesh forwarding to the host GPU)
- **App-Bound cookie encryption**: working through the Elevation Service (`APPB` key), matching Win10+ behavior
- **Video decode**: FFmpeg software decode works (H.264/VP9); chrome://gpu reports hardware-accelerated capability
- **Disabled by design**: WebGPU and WebNN (Win7 has no D3D12/WinML runtime; force-enabling them trips the GPU-process crash fuse — abandoned per spec); DCOMP (a Win8+ platform component with no substitute)
- **Browser experience**: correct Aero frame/corners/resizing, no 1px titlebar line, sign-in and extension persistence, OSCrypt v20

## Repository layout

```
src/            all self-developed compatibility-layer source
  cw7/          w7k32/w7u32/w7bp proxy DLL sources and binary-patch scripts
  installer/    installer build pipeline (build.py, setup.cc, static gates gates.py)
  win7-fix/     general-purpose Win7 API completion implementations
artifacts/      self-built artifacts (prebuilt proxy DLLs and export definitions)
  proxies/      w7*.dll proxies + api-ms-* contract stubs
tools/          ordinal tables, validation harnesses
gpu-mesh-patches/  all patches for the gpu-mesh remote vulkan driver (git format-patch series, with apply instructions)
docs/           handoff documents and verification screenshots
```

## Building the single-file offline installer

**Linux**: Python 3.11+, Zig 0.13, mingw-w64, p7zip, `pefile`.

```bash
pip install pefile
python src/installer/build.py /path/to/ChromeStandaloneSetup64.exe /path/to/ChromeWin7Setup.exe
```

**Windows**: Python 3.11+, w64devkit (g++/windres), makecab, 7-Zip, Zig 0.13, pefile, pywin32 — make sure `7z`, `zig`, `g++`, `windres`, `makecab` are on PATH.

```powershell
python -m pip install pefile pywin32
python src/installer/build.py C:\Packages\ChromeStandaloneSetup64.exe C:\Packages\ChromeWin7Setup.exe
```

The build script verifies the SHA-256 of the pinned official installer, downloads the pinned-revision Chromium open-source mini_installer and license, and compiles the outer installer plus the self-developed Win7 setup logic. The browser payload comes from the official EXE; the build rewrites PE version fields and import tables (the original Authenticode signature is invalidated as a consequence — expected). MSI and Google Update are excluded from the package.

Static release gates (`src/installer/gates.py`): every PE version ≤ 6.1, zero api-ms residues, zero self-forwarding, zero missing functions against the Win7 export tables, no NOP sleds, correct CheckSums — any violation fails the build.

## Install and uninstall

Administrator rights required. Run the generated EXE, or pass `--silent` for a silent install.

- The installer waits for running Chrome instances to exit, then stops and re-registers the GoogleChromeElevationService
- System-file copies the compatibility layer needs (`version.dll`, `bcryptprimitives.dll`) are **lifted from the target machine's own System32 at install time** — never shipped in the package
- Uninstall: via "Programs and Features", or run `Application\Installer\setup.exe --uninstall --silent`

## QEMU remote-GPU verification (experimental facility)

Hardware-acceleration verification in this project does not depend on a real machine: the QEMU Win7 guest forwards graphics calls to the host NVIDIA GPU through the [gpu-mesh](gpu-mesh-patches/) remote vulkan driver. The patches are archived in `gpu-mesh-patches/` as a format-patch series, including the baseline commit and `git am` apply instructions. In a mesh environment the injector adds vulkan-family startup flags (the virtual display adapter is fully blocklisted by Chrome); **on real machines no mesh server exists and the command line is byte-identical to stock**.

## Legal notes

- This repository contains no Google Chrome binaries. Chrome is a trademark and copyrighted property of Google LLC
- This repository contains no Microsoft Windows system files. The few system-file copies needed at install time come from the user's own target machine
- The compatibility-layer code is an independent, clean implementation
- This project is for study and research only. The modified Chrome binaries it produces **must not be redistributed** — the Google Chrome EULA prohibits modification and redistribution
