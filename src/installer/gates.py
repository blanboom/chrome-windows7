"""Pre-release static gates (final stable spec, section 4). Run against the
staged Chrome-bin tree; exits nonzero with a report on any violation.

 1. every .exe/.dll: PE OSVersion and SubsystemVersion <= 6.1
 2. zero api-ms-win-* module references in import/delay tables
 3. zero self-forwarding exports
 4. zero missing functions: every import resolves against the Win7 system
    export table or the shipped shims (forwarder chains followed)
 5. shared shims byte-identical between Application\\ and Application\\<ver>\\
 6. no w7*.dll imports CreateThread; no ungated disk-log paths in shims
 7. OptionalHeader.CheckSum correct for all PE files
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[2]
WIN7_EXPORTS = ROOT / "artifacts/win7-exports.json"

EXTRACT_TIMEOUT = None


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_modules(pe):
    """[(module_bytes_lowercase, funcs:set)] for static+delay imports."""
    out = {}
    for attr, isdelay in (("DIRECTORY_ENTRY_IMPORT", False),
                         ("DIRECTORY_ENTRY_DELAY_IMPORT", True)):
        for entry in getattr(pe, attr, []) or []:
            funcs = set()
            for imp in entry.imports:
                if imp.name:
                    funcs.add(imp.name.lower())
                elif imp.ordinal is not None:
                    funcs.add(("ord", imp.ordinal))
            out.setdefault(entry.dll.lower(), set()).update(funcs)
    return out


def exports_of(path, depth=0):
    """{name: forwarder-or-None} of a PE's export table."""
    result = getattr(exports_of, "_cache", {}).get(str(path))
    if result is not None:
        return result
    result = {}
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            base = pe.DIRECTORY_ENTRY_EXPORT.struct.Base
            for i, sym in enumerate(pe.DIRECTORY_ENTRY_EXPORT.symbols):
                fwd = sym.forwarder.decode().lower() if sym.forwarder else None
                key = sym.name.lower() if sym.name else ("ord", base + i)
                result[key] = fwd
                # ordinal-imported functions still carry names; index both
                if sym.name:
                    result[("ord", base + i)] = fwd
        pe.close()
    except Exception:
        pass
    if not hasattr(exports_of, "_cache"):
        exports_of._cache = {}
    exports_of._cache[str(path)] = result
    return result


def main(appdir):
    appdir = Path(appdir)
    version_dirs = [d for d in appdir.iterdir()
                    if d.is_dir() and d.name[0].isdigit()]
    version = version_dirs[0] if version_dirs else None
    win7 = {k: {n.lower(): o for n, o in v.items()}
            for k, v in json.loads(WIN7_EXPORTS.read_text()).items()}
    pes = [f for f in appdir.rglob("*")
           if f.suffix.lower() in (".exe", ".dll") and f.is_file()]
    failures = []

    # ---- gates 1, 2, 7: per-PE version, apiset residue, checksum
    for f in pes:
        pe = pefile.PE(str(f), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
        ov = (pe.OPTIONAL_HEADER.MajorOperatingSystemVersion,
              pe.OPTIONAL_HEADER.MinorOperatingSystemVersion)
        sv = (pe.OPTIONAL_HEADER.MajorSubsystemVersion,
              pe.OPTIONAL_HEADER.MinorSubsystemVersion)
        if ov > (6, 1) or sv > (6, 1):
            failures.append(f"G1 {f.name}: OSVer {ov} SubsysVer {sv} > 6.1")
        for mod in collect_modules(pe):
            if mod.startswith(b"api-ms-win-"):
                failures.append(f"G2 {f.name}: api-set residue {mod.decode()}")
        want = pe.generate_checksum()
        if pe.OPTIONAL_HEADER.CheckSum != want:
            failures.append(f"G7 {f.name}: checksum {pe.OPTIONAL_HEADER.CheckSum:#x}"
                            f" != {want:#x}")
        pe.close()

    # ---- gate 3: self-forwarding exports (would deadlock the loader)
    for f in pes:
        own = f.name.lower()
        for name, fwd in exports_of(f).items():
            if fwd and fwd.split(".")[0] + ".dll" == own:
                failures.append(f"G3 {f.name}: self-forward {name if isinstance(name,bytes) else name}")

    # ---- gate 4: import resolution closure
    def resolve(importer, mod, func, seen=()):
        """True if (mod, func) resolves on stock Win7 or via shipped shims."""
        modname = mod.decode()
        # module is a shipped file?
        for base in ([appdir, version] if version else [appdir]):
            cand = base / modname
            if cand.exists() and cand != importer:
                ex = exports_of(cand)
                if func in ex:
                    fwd = ex[func]
                    if not fwd:
                        return True
                    target, tfunc = fwd.split(".", 1)
                    if target + ".dll" == modname:
                        return False  # self loop
                    if (mod, func) in seen:
                        return False
                    return resolve(importer, target.encode() + b".dll",
                                   tfunc.encode(), seen + ((mod, func),))
                return False
        # verorig.dll is the install-time renamed copy of the stock system
        # version.dll; resolve it through the version.dll export table.
        table = win7.get("version.dll" if modname == "verorig.dll" else modname, {})
        if isinstance(func, tuple):
            return "#" + str(func[1]) in table or func[1] in table.values()
        return func.decode() in table

    for f in pes:
        pe = pefile.PE(str(f), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
        for mod, funcs in collect_modules(pe).items():
            if mod.startswith(b"api-ms-win-"):
                continue  # reported under G2
            for func in funcs:
                if not resolve(f, mod, func):
                    label = func if isinstance(func, bytes) else f"ord{func[1]}"
                    failures.append(f"G4 {f.name}: {mod.decode()}!{label} unresolved")
        pe.close()

    # ---- gate 5: shared shims byte-identical across both dirs
    if version:
        for f in appdir.glob("*.dll"):
            other = version / f.name
            if other.exists() and sha256(f) != sha256(other):
                failures.append(f"G5 {f.name}: differs between Application\\ and {version.name}\\")
        for f in version.glob("*.dll"):
            other = appdir / f.name
            if other.exists() and sha256(f) != sha256(other):
                failures.append(f"G5 {f.name}: differs between Application\\ and {version.name}\\")

    # ---- gate 6: no CreateThread import / no log paths in w7*.dll
    for f in pes:
        if not f.name.lower().startswith("w7"):
            continue
        blob = f.read_bytes()
        if b"C:\\w7logs" in blob or b"w7k32-patch" in blob or b"C:/w7logs" in blob:
            failures.append(f"G6 {f.name}: disk log path present")
        pe = pefile.PE(str(f), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
        for mod, funcs in collect_modules(pe).items():
            if b"createthread" in funcs:
                failures.append(f"G6 {f.name}: imports CreateThread")
        pe.close()

    # ---- gate 8 (source, spec 4.2.1): w7k32 DllMain loader-lock discipline
    impl = (ROOT / "src/cw7/cw7impl.c").read_text()
    dm = impl.split("BOOL WINAPI DllMainCRTStartup", 1)[1].split("/* ---------------- kernel32", 1)[0]
    for bad in ("LoadLibraryW", "FindFirstFileW", "CreateThread", "cw7_preload_shims()"):
        if bad in dm:
            failures.append(f"G8 w7k32 DllMain references {bad}")
    if "cw7_loader_lock_held" not in impl:
        failures.append("G8 init path missing loader-lock hold detection")
    if "cw7_self_is_chrome_exe" not in impl:
        failures.append("G8 preload missing chrome.exe image whitelist")
    pre = impl.split("static void cw7_preload_shims(void)", 1)[1].split("#endif", 1)[0]
    if "api-ms-win-*" in pre:
        failures.append("G8 preload still scans api-ms-win-*.dll")

    # ---- gate 9 (source, spec 4.2.2): version.dll VEH discipline
    wf = (ROOT / "src/win7-fix/win7fix.c").read_text()
    vehreg = wf.split("AddVectoredExceptionHandler", 1)
    if "if(wf_debug_enabled())" not in wf:
        failures.append("G9 version.dll VEH registration not gated behind CW7_DEBUG")
    ls = wf.split("static void log_stack", 1)[1].split("/* targeted diagnostic", 1)[0]
    if "VirtualQuery((void*)at" not in ls or "stkbase" not in ls:
        failures.append("G9 log_stack missing VirtualQuery/StackBase bounds validation")

    if failures:
        print("\n".join(failures))
        print(f"GATES FAILED: {len(failures)} violation(s)")
        return 1
    print(f"gates: {len(pes)} PEs clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
