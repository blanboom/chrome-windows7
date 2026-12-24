"""Build a Win7 EXE from Google's x64 standalone Chrome installer.

Run on Windows with Python 3.11+, w64devkit (g++ and windres), makecab,
7-Zip, Zig 0.13, pefile and pywin32. Keep both EXEs outside the checkout.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import time
import subprocess
import tempfile
from urllib.request import urlopen

import sys

if sys.platform == "win32":
    import win32api

ON_WINDOWS = sys.platform == "win32"
# w64devkit on Windows vs distro mingw on Linux.
CXX = "g++" if ON_WINDOWS else "x86_64-w64-mingw32-g++"
WINDRES = "windres" if ON_WINDOWS else "x86_64-w64-mingw32-windres"

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERSION = "159.0.8154.113"
# chrome-for-testing win64 zip (Google stopped serving the retail offline
# installer at the old dl.google.com URL; the MSI/omaha channels still lag
# behind this stable release).
OFFLINE_SHA256 = "48e4a487b3f4e82d0b8ec5e1dff367f069857431c72bccfad158cdab8dabe437"
REVISION = "refs/tags/159.0.8154.113"
SOURCE = f"https://chromium.googlesource.com/chromium/src/+/{REVISION}/"
MINI = Path("chrome/installer/mini_installer")


def fetch(path, fmt="TEXT"):
    # googlesource rate-limits parallel fetches with transient 503s
    for attempt in range(6):
        try:
            with urlopen(f"{SOURCE}{path.as_posix()}?format={fmt}", timeout=90) as response:
                data = response.read()
            return base64.b64decode(data) if fmt == "TEXT" else json.loads(data[5:])
        except Exception:
            if attempt == 5:
                raise
            time.sleep(4 * (attempt + 1))


def fetch_sources(work):
    dest = work / MINI
    dest.mkdir(parents=True)
    entries = fetch(MINI, "JSON")["entries"]

    def download(entry):
        name = entry["name"]
        if not name.endswith((".cc", ".h")) or name.endswith(("_test.cc", "_unittest.cc", "_exe_main.cc")):
            return
        data = fetch(MINI / name)
        blob = b"blob %d\0" % len(data) + data
        if hashlib.sha1(blob).hexdigest() != entry["id"]:
            raise ValueError(f"Unexpected Chromium source for {name}")
        (dest / name).write_bytes(data)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(download, entries))
    # Upstream extracts next to the EXE, which fails on offline media.
    # Keep Chromium's randomized, ACL-protected subdirectory in %TEMP%.
    mini = dest / "mini_installer.cc"
    source = mini.read_text(encoding="utf-8")
    original = """  // Create a directory next to the current module.
  return GetModuleDir(module, &base_path) &&
         CreateWorkDir(base_path.get(), work_dir, exit_code);"""
    replacement = """  DWORD len = ::GetTempPathW(base_path.capacity(), base_path.get());
  if (!len || len >= base_path.capacity()) {
    *exit_code = ProcessExitResult(UNABLE_TO_GET_WORK_DIRECTORY);
    return false;
  }
  return CreateWorkDir(base_path.get(), work_dir, exit_code);"""
    if source.count(original) != 1:
        raise ValueError("Unexpected mini_installer work directory implementation")
    mini.write_text(source.replace(original, replacement), encoding="utf-8")
    # The standalone build uses MinGW's CRT and the unbranded configuration.
    for folder in ("base", "build"):
        (work / folder).mkdir()
    (work / "base/compiler_specific.h").write_text("#define UNSAFE_TODO(...) __VA_ARGS__\n")
    (work / "build/branding_buildflags.h").write_text("#define BUILDFLAG(flag) 0\n")
    return fetch(Path("LICENSE"))


def stage(work, offline):
    with offline.open("rb") as file:
        h = hashlib.sha256()
        for chunk in iter(lambda: file.read(1 << 20), b""):
            h.update(chunk)
        if h.hexdigest() != OFFLINE_SHA256:
            raise ValueError(f"Expected Google's standalone Chrome {VERSION} x64 installer")

    app = work / "Chrome-bin"
    if offline.read_bytes()[:2] == b"PK":
        # Chrome for Testing zip: flat chrome-win64/ tree. Restructure into
        # the retail layout (version dir next to the stub exes).
        import zipfile
        zipfile.ZipFile(offline).extractall(work / "cft")
        flat = work / "cft" / "chrome-win64"
        app.mkdir()
        for name in ("chrome.exe", "chrome_proxy.exe"):
            shutil.move(str(flat / name), app / name)
        version = app / VERSION
        shutil.move(str(flat), version)
        for junk in ("setup.exe", "ABOUT", "First Run", "os_update_handler.exe"):
            (version / junk).unlink(missing_ok=True)
        if (version / "os_update_handler.exe").exists():
            raise ValueError("os_update_handler still present")
    else:
        # Only extract the browser from the offline bundle. No setup process runs.
        inner = f"{VERSION}_chrome_installer.exe"
        for args in (["x", offline, "updater.7z"], ["e", "updater.7z", "-r", inner],
                     ["x", inner, "chrome.7z"], ["x", "chrome.7z"]):
            subprocess.run(["7z", *args], cwd=work, check=True)

        version = app / VERSION
    (version / "os_update_handler.exe").unlink(missing_ok=True)
    patch_pe = runpy.run_path(str(ROOT / "src/cw7/patch-pe-version.py"))["patch_pe"]
    patch_imports = runpy.run_path(str(ROOT / "src/cw7/patch-module-names.py"))["patch"]
    patch_elevator = runpy.run_path(str(ROOT / "src/cw7/patch-elevation-service.py"))["patch"]
    patch_pa_mask = runpy.run_path(str(ROOT / "src/cw7/patch-pa-mask.py"))["patch_pa_mask"]
    patch_ua_platform = runpy.run_path(str(ROOT / "src/cw7/patch-ua-platform.py"))["patch_ua_platform"]
    patch_critsec_mod = runpy.run_path(str(ROOT / "src/cw7/patch-critsec-flags.py"))
    patch_webgpu_luid = runpy.run_path(str(ROOT / "src/cw7/patch-webgpu-luid.py"))["patch"]
    patch_titlebar = runpy.run_path(str(ROOT / "src/cw7/patch-titlebar-alpha.py"))["patch"]
    fix_checksum = runpy.run_path(str(ROOT / "src/cw7/fix-checksum.py"))["fix"]
    for file in app.rglob("*"):
        if file.suffix.lower() in {".exe", ".dll"}:
            patch_pe(file)
        if file.name in {"chrome.exe", "chrome.dll", "chrome_elf.dll", "chrome_proxy.exe",
                          "optimization_guide_internal.dll", "elevation_service.exe",
                          "widevinecdm.dll", "notification_helper.exe",
                          "elevated_tracing_service.exe"}:
            patch_imports(str(file))
        if file.name == "elevation_service.exe":
            patch_elevator(str(file))
        if file.name == "chrome_elf.dll":
            file.write_bytes(patch_critsec_mod["patch"](file.read_bytes(), str(file)))
        if file.name == "chrome.exe":
            # Win7 has 8TB of user VA vs Win10's 128TB: keep PartitionAlloc's
            # randomized reserve hints in range so probes stop failing.
            patch_pa_mask(str(file))
            # crashpad passes the Win8.1+ flag 0x10000000 to a dynamically
            # resolved InitializeCriticalSectionEx, bypassing w7k32; Win7
            # rejects it (0x57) and spams debug.log. Zero the flag constant.
            file.write_bytes(patch_critsec_mod["patch"](file.read_bytes(), str(file)))
        if file.name == "chrome.dll":
            # UA-CH GetPlatformVersion() hits NOTREACHED on Win7 (enum < 7);
            # clamp to the Win10 fallback so Chrome stops depending on the
            # injected --user-agent bypass.
            patch_ua_platform(str(file))
            # WebGPU hard-requires an ANGLE-D3D11 LUID on Windows; skip the
            # chaining block so Vulkan/D3D11-DXVK enumeration can proceed.
            file.write_bytes(patch_webgpu_luid(file.read_bytes(), str(file)))
            # Win7 Aero shows a 1px dark accent-border line at y=0 of the
            # restored titlebar (the blend alpha is sourced for a Win10 frame
            # that does not exist here). Zero the alpha byte.
            patch_titlebar(str(file))
        # Every binary patch above leaves OptionalHeader.CheckSum stale;
        # correct checksums keep loaders and enterprise AV engines happy.
        if file.suffix.lower() in {".exe", ".dll"}:
            fix_checksum(str(file))

    # Replace the bundled LiteRT WebGPU accelerator with the current upstream
    # prebuilt. Chrome 159 vendors a build whose ml-drift elementwise kernels
    # misread low-rank constant tensors (every non-scalar constant collapsed
    # along dim0, breaking all real-world WebNN-GPU bias/weight math); fixed
    # upstream in ml-drift feaf2340 and shipped in the pinned prebuilt. The
    # newer build also drops the hardcoded D3D12 backend requirement that made
    # WebNN-GPU impossible on Win7, so the patch-litert-backend.py rewrite is
    # no longer needed. Its api-set imports are rewritten by patch_imports so
    # the DLL loads on a stock Win7 install.
    litert_url = ("https://github.com/google-ai-edge/LiteRT/raw/"
                  "727e05e58ba3779d6c7b35c6a2058ecf5cb903d7/"
                  "litert/prebuilt/windows_x86_64/libLiteRtWebGpuAccelerator.dll")
    litert_sha256 = "b48d84a426b356c5075f10591997b25958abdfb5f34eea0ec44ab652b8ad484f"
    litert = work / "libLiteRtWebGpuAccelerator.dll"
    if not litert.exists():
        with urlopen(litert_url, timeout=300) as response:
            litert.write_bytes(response.read())
    if hashlib.sha256(litert.read_bytes()).hexdigest() != litert_sha256:
        raise ValueError("Unexpected LiteRT accelerator binary")
    litert_in_tree = version / "libLiteRtWebGpuAccelerator.dll"
    shutil.copyfile(litert, litert_in_tree)
    patch_imports(str(litert_in_tree))
    fix_checksum(str(litert_in_tree))

    # Trim locale resources to the user's set (saves ~43 MB of package size).
    locales = version / "Locales"
    if locales.exists():
        keep = {"en-US.pak", "en-GB.pak", "zh-CN.pak", "zh-TW.pak"}
        for pak in locales.glob("*.pak"):
            if pak.name not in keep:
                pak.unlink()

    # Windows copies this helper alone into each web app's profile directory.
    # The Chrome 159 launcher imports WinRT and cannot load there on Win7.
    subprocess.run([CXX, "-std=c++20", "-static", "-Os", "-s", "-municode", "-mwindows",
                    f'-DCHROME_VERSION=L"{VERSION}"', HERE / "pwa_launcher.cc",
                    "-o", version / "chrome_pwa_launcher.exe", "-ladvapi32"], check=True)

    shim = ROOT / "src/win7-fix"
    subprocess.run(["zig", "cc", "-target", "x86_64-windows-gnu", "-nostdlib", "-shared",
                    "-O2", "-s", shim / "win7fix.c", shim / "version-shim.def",
                    "-lkernel32", "-ladvapi32", "-Wl,-e,DllMain", "-o", "version.dll"],
                   cwd=work, check=True)
    proxies = ROOT / "artifacts/proxies"
    # Rebuild modified proxies. The prebuilt Winsock DLL has a custom
    # ordinal map and must not be replaced by a plain linker output.
    zig_lib = Path(json.loads(subprocess.check_output(["zig", "env"]))["lib_dir"]).resolve()
    cw7 = ROOT / "src/cw7"
    rebuild = {
        "w7k32.dll": [cw7 / "cw7impl.c", proxies / "w7k32.dll.def", "-DCW7_PRELOAD_SHIMS"],
        "w7u32.dll": [cw7 / "cw7impl.c", proxies / "w7u32.dll.def",
                      "-DCW7_USER32", "-luser32", "-lcomctl32"],
        "w7nt.dll": [cw7 / "w7nt.c", cw7 / "w7nt.def", "-lntdll"],
        "w7bp.dll": [cw7 / "cw7impl.c", proxies / "w7bp.dll.def"],
        "w7a32.dll": [cw7 / "cw7impl.c", proxies / "w7a32.dll.def"],
        "w7o.dll": [cw7 / "cw7impl.c", proxies / "w7o.dll.def"],
        "w7h10.dll": [cw7 / "w7h10.c", cw7 / "w7h10.def"],
        "w7sc20.dll": [cw7 / "w7sc20.c", cw7 / "w7sc20.def"],
        "w7mf.dll": [cw7 / "cw7impl.c", proxies / "w7mf.dll.def"],
        "w7n32.dll": [cw7 / "cw7impl.c", proxies / "w7n32.dll.def"],
        "w7t.dll": [cw7 / "cw7impl.c", proxies / "w7t.dll.def"],
        "w7uen.dll": [cw7 / "cw7impl.c", proxies / "w7uen.dll.def"],
        "w7uia.dll": [cw7 / "cw7impl.c", proxies / "w7uia.dll.def"],
        "w7wh.dll": [cw7 / "cw7impl.c", proxies / "w7wh.dll.def"],
    }
    for name, inputs in rebuild.items():
        subprocess.run(["zig", "cc", "-target", "x86_64-windows-gnu", "-shared", "-nostdlib",
                        "-fno-stack-protector", "-O2", "-s", "-isystem",
                        zig_lib / "libc/include/any-windows-any",
                        *inputs,
                        "-lkernel32", "-lbcrypt", "-lws2_32", "-Wl,-e,DllMainCRTStartup",
                        "-o", name], cwd=work, check=True)
    # w7w32 must keep ws2_32's canonical export ordinals (chrome.dll imports
    # 23 of them BY ORDINAL). lld drops @ordinal on forwarder exports; GNU ld
    # honors them, so this one is built with mingw gcc from the annotated def.
    subprocess.run(["x86_64-w64-mingw32-gcc", "-shared", "-O2", "-s", "-nostdlib",
                    str(cw7 / "cw7impl.c"), str(proxies / "w7w32.dll.def"),
                    "-lkernel32", "-lbcrypt", "-lws2_32",
                    "-o", "w7w32.dll"], cwd=work, check=True)
    # DirectWrite COM wrapper (C++) built with mingw g++, not zig.
    subprocess.run(["x86_64-w64-mingw32-gcc" if not ON_WINDOWS else "x86_64-w64-mingw32-gcc", "-shared", "-O2", "-s", "-std=c99",
                    str(cw7 / "w7dw.c"), str(cw7 / "w7dw.def"), "-ldwrite",
                    "-o", "w7dw.dll"], cwd=work, check=True)
    shutil.copyfile(work / "w7dw.dll", app / "w7dw.dll")
    shutil.copyfile(work / "w7dw.dll", version / "w7dw.dll")
    for dest in (app, version):
        # Only w7*-named shims ship in the package (P1-6): with hardware
        # WebGPU/WebNN out of scope there is no in-tree consumer of the
        # api-ms-* contract-named copies (the gpu-mesh ICD was their only
        # user, and its copies ship with the driver itself).
        for file in proxies.glob("w7*.dll"):
            if file.name not in rebuild and file.name != "w7w32.dll":
                shutil.copyfile(file, dest / file.name)
        for name in rebuild:
            shutil.copyfile(work / name, dest / name)
        shutil.copyfile(work / "w7w32.dll", dest / "w7w32.dll")
        # chrome_elf resolves ProcessPrng at runtime by module name
        # ("bcryptprimitives.dll") and int3-dies when it is missing; Win7's
        # real system bcryptprimitives.dll does not export ProcessPrng.
        # Ship the shim under the canonical name too: it re-exports the six
        # CNG interface getters to the real system library, so nothing is
        # shadowed, while ProcessPrng keeps chrome_elf alive.
        shutil.copyfile(work / "w7bp.dll", dest / "bcryptprimitives.dll")
        # Forward target for the six CNG interface getters: the genuine Win7
        # system library under a non-shadowed name, so the app-dir shim cannot
        # self-recurse.
        shutil.copyfile(proxies / "bprorig.dll", dest / "bprorig.dll")
        for name in ("dcomp.dll", "d3d12.dll"):
            shutil.copy(ROOT / "src/win7-missing-dlls" / name, dest)
        shutil.copy(work / "version.dll", dest)
    # Checksums for every self-built shim (zig/mingw emit no valid checksum).
    for file in app.rglob("*"):
        if file.suffix.lower() in {".exe", ".dll"} and file.name.lower().startswith(
                ("w7", "version.", "bcryptprimitives", "bprorig", "dcomp", "d3d12")):
            fix_checksum(str(file))
    # Static release gates (spec section 4): fail the build on any violation.
    gates = runpy.run_path(str(HERE / "gates.py"))["main"]
    if gates(str(app)) != 0:
        raise ValueError("static release gates failed")
    return app


def cabinet(work, app):
    commands = [
        ".OPTION EXPLICIT", ".Set CabinetNameTemplate=chrome.cab",
        ".Set DiskDirectoryTemplate=package", ".Set MaxDiskSize=0",
        ".Set Cabinet=on", ".Set Compress=on", ".Set CompressionType=MSZIP",
        ".Set MaxCabinetSize=0", ".Set FolderSizeThreshold=0",
    ]
    count = 0
    for file in sorted(app.rglob("*")):
        if not file.is_file() or file.name.lower() == "verorig.dll":
            continue
        if file.suffix.lower() == ".msi" or file.name.lower() in {
            "updater.exe", "googleupdate.exe", "googleupdater.exe", "setup.exe",
            "os_update_handler.exe", "updater.7z",
        }:
            raise ValueError(f"Unexpected installer component {file.name}")
        commands.append(f'"{file}" "{file.relative_to(app)}"')
        count += 1
    if ON_WINDOWS:
        (work / "package.ddf").write_text("\n".join(commands) + "\n", encoding="mbcs")
        with (work / "makecab.log").open("w") as log:
            subprocess.run(["makecab", "/f", "package.ddf"], cwd=work, check=True, stdout=log)
    else:
        # makecab is Windows-only; cabarchive writes spec-compliant MSZIP
        # cabinets (roundtrip-verified byte-exact through 7z/cabextract).
        import cabarchive
        arc = cabarchive.CabArchive()
        for line in commands:
            if not line.startswith('"'):
                continue
            srcpath, arcname = line.strip().split('" "')
            srcpath = srcpath.strip('"')
            arcname = arcname.strip('"').replace("/", "\\")
            arc[arcname] = cabarchive.CabFile(Path(srcpath).read_bytes())
        (work / "package").mkdir(exist_ok=True)
        (work / "package/chrome.cab").write_bytes(arc.save(compress=True))
    return count


def compile_installer(work, version, count, license_text, output):
    shutil.copy(HERE / "setup.manifest", work)
    archive = (work / "package/chrome.cab").read_bytes()
    digest = ", ".join(f"0x{byte:02x}" for byte in hashlib.sha256(archive).digest())
    (work / "payload.h").write_text(
        f'constexpr DWORD kFileCount = {count};\nconstexpr wchar_t kVersion[] = L"{version}";\n'
        f"constexpr BYTE kCabSha256[] = {{{digest}}};\n"
    )
    (work / "setup.rc").write_text('1 24 "setup.manifest"\n')
    subprocess.run([WINDRES, "setup.rc", "-O", "coff", "-o", "manifest.o"],
                   cwd=work, check=True)
    incs = ["-I."]
    if not ON_WINDOWS:
        # mingw headers are lowercase on disk; chromium sources include them
        # with Windows casing (NTSecAPI.h, ShlObj.h, ...). Windows w64devkit
        # never notices because its filesystem is case-insensitive. Overlay
        # exact-case symlinks for every capitalized include the sources use.
        overlay = work / "wininc"
        overlay.mkdir(exist_ok=True)
        sysroot = Path(subprocess.check_output(
            [CXX, "-print-sysroot"], text=True).strip()) / "mingw/include"
        if not sysroot.is_dir():
            sysroot = Path("/usr/x86_64-w64-mingw32/include")
        import re as _re
        names = set()
        for cc in (work / MINI).glob("*.cc"):
            names.update(_re.findall(r'#include\s+<([A-Z][^>]+\.h)>', cc.read_text(errors="ignore")))
        names.update(_re.findall(r'#include\s+<([A-Z][^>]+\.h)>', (HERE / "mini_main.cc").read_text(errors="ignore")))
        names.update(_re.findall(r'#include\s+<([A-Z][^>]+\.h)>', (HERE / "setup.cc").read_text(errors="ignore")))
        for name in names:
            if (overlay / name).exists():
                continue
            for cand in (sysroot / name.lower(), sysroot / name):
                if cand.exists():
                    (overlay / name).symlink_to(cand)
                    break
        incs.append("-I" + str(overlay))
    common = [CXX, "-std=c++20", "-static", "-Os", "-s", "-DUNICODE", "-D_UNICODE",
              "-DNOMINMAX", "-D_WIN32_WINNT=0x0601", *incs, "-mwindows", "manifest.o"]
    subprocess.run([*common, "-municode", HERE / "setup.cc", "-o", "setup.exe",
                    "-lsetupapi", "-lshlwapi", "-ladvapi32", "-lshell32", "-lole32", "-luuid",
                    "-lcrypt32"],
                   cwd=work, check=True)
    exe = work / "installer.exe"
    sources = [f for f in sorted((work / MINI).glob("*.cc"))
               if not f.name.endswith(("_test.cc", "_unittest.cc", "_exe_main.cc"))]
    subprocess.run([*common, HERE / "mini_main.cc", *sources, "-o", exe,
                    "-ladvapi32", "-lshell32", "-lcabinet"], cwd=work, check=True)
    # Chromium scans BN for an uncompressed setup executable and Chrome archive.
    if ON_WINDOWS:
        update = win32api.BeginUpdateResource(str(exe), False)
        try:
            win32api.UpdateResource(update, "BN", "CHROME.CAB", archive)
            win32api.UpdateResource(update, "BN", "SETUP.EXE", (work / "setup.exe").read_bytes())
            win32api.UpdateResource(update, 10, "CHROMIUM_LICENSE", license_text)
        except BaseException:
            win32api.EndUpdateResource(update, True)
            raise
        win32api.EndUpdateResource(update, False)
    else:
        # win32api is Windows-only. windres compiles the same BN resource
        # tree (verified byte-structure-identical to the win32api result
        # with pefile: BN/CHROME.CAB/1033, BN/SETUP.EXE/1033,
        # 10/CHROMIUM_LICENSE/1033) directly into a fresh installer link.
        (work / "license.txt").write_bytes(license_text if isinstance(license_text, bytes) else license_text.encode())
        shutil.copy(work / "package/chrome.cab", work / "chrome.cab")
        shutil.copy(work / "setup.exe", work / "setupres.exe")
        (work / "payload.rc").write_text(
            '1 24 "setup.manifest"\n'
            'CHROME.CAB BN "chrome.cab"\n'
            'SETUP.EXE BN "setupres.exe"\n'
            'CHROMIUM_LICENSE 10 "license.txt"\n')
        subprocess.run([WINDRES, "payload.rc", "-O", "coff", "-o", "payload.o"],
                       cwd=work, check=True)
        relink = [CXX, "-std=c++20", "-static", "-Os", "-s", "-DUNICODE", "-D_UNICODE",
                  "-DNOMINMAX", "-D_WIN32_WINNT=0x0601", *incs, "-mwindows",
                  "payload.o", HERE / "mini_main.cc", *sources, "-o", exe,
                  "-ladvapi32", "-lshell32", "-lcabinet"]
        subprocess.run(relink, cwd=work, check=True)
    exe.replace(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("offline", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    offline = args.offline.resolve()
    output = args.output.resolve()
    if output == offline or output.suffix.lower() != ".exe":
        parser.error("Choose a different EXE for the output")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        work = Path(folder)
        app = stage(work, offline)
        license_text = fetch_sources(work)
        count = cabinet(work, app)
        compile_installer(work, VERSION, count, license_text, output)


if __name__ == "__main__":
    main()
