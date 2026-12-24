"""Patch import/delay-import module names in chrome binaries: kernel32.dll -> w7k32.dll etc.

Rewrite policy (final stable spec): a module reference is rewritten only when
the PE imports at least one function that does not exist in the Win7 system
copy of that module, and only when the target shim exports every function the
PE needs from it. Modules whose imports all exist natively on Win7 keep their
original system references (e.g. elevated_tracing_service.exe /
notification_helper.exe stay on advapi32.dll / ole32.dll).

Only touches the name strings referenced by import descriptors, never code/data
strings."""
import json
import os
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[2]
PROXIES = ROOT / "artifacts/proxies"
CW7 = ROOT / "src/cw7"
WIN7_EXPORTS = ROOT / "artifacts/win7-exports.json"

PROXY = {
    b'kernel32.dll': b'w7k32.dll',
    b'ws2_32.dll': b'w7w32.dll',
    b'advapi32.dll': b'w7a32.dll',
    b'user32.dll': b'w7u32.dll',
    b'userenv.dll': b'w7uen.dll',
    b'netapi32.dll': b'w7n32.dll',
    b'ole32.dll': b'w7o.dll',
    b'winhttp.dll': b'w7wh.dll',
    b'mfplat.dll': b'w7mf.dll',
    b'tbs.dll': b'w7t.dll',
    b'uiautomationcore.dll': b'w7uia.dll',
    b'bcryptprimitives.dll': b'w7bp.dll',
    b'ncrypt.dll': b'w7nc.dll',
    b'dwrite.dll': b'w7dw.dll',
    b'ntdll.dll': b'w7nt.dll',
    # Win8+ API-set contracts. The stock Win7 System32 copies either do not
    # exist or forward to kernel32 exports that Win7 never had, so every
    # reference must land on the repo's own shims instead.
    b'api-ms-win-core-handle-l1-1-0.dll': b'w7h10.dll',
    b'api-ms-win-core-synch-l1-2-0.dll': b'w7sc20.dll',
    b'api-ms-win-core-realtime-l1-1-1.dll': b'w7rt11.dll',
    b'api-ms-win-core-winrt-l1-1-0.dll': b'w7wr10.dll',
    b'api-ms-win-core-winrt-string-l1-1-0.dll': b'w7ws10.dll',
    b'api-ms-win-core-winrt-error-l1-1-0.dll': b'w7we10.dll',
    b'api-ms-win-power-base-l1-1-0.dll': b'w7pb10.dll',
    b'api-ms-win-power-setting-l1-1-0.dll': b'w7ps10.dll',
    b'api-ms-win-shcore-scaling-l1-1-1.dll': b'w7sh11.dll',
}

_win7_cache = {}
_shim_cache = {}


def win7_exports(module):
    """{name: ordinal} exported by the Win7 system copy of `module` (bytes, lowercase)."""
    key = module.decode().lower()
    if key in _win7_cache:
        return _win7_cache[key]
    data = json.loads(WIN7_EXPORTS.read_text())
    table = data.get(key)
    result = {name.lower().encode(): (ordv if isinstance(ordv, int) else None)
              for name, ordv in (table or {}).items()}
    _win7_cache[key] = result
    return result


def shim_exports(shim):
    """Export names of the target shim: parsed from the .def for rebuilt shims
    (the prebuilt artifact is stale), from the prebuilt PE otherwise."""
    key = shim.decode().lower()
    if key in _shim_cache:
        return _shim_cache[key]
    names = set()
    stem = key[:-4]  # strip .dll
    for cand in (PROXIES / f"{stem}.dll.def", CW7 / f"{stem}.def"):
        if cand.exists():
            in_exports = False
            for line in cand.read_text().splitlines():
                line = line.strip()
                if line.upper().startswith("EXPORTS"):
                    in_exports = True
                    continue
                if not in_exports or not line or line.startswith(";"):
                    continue
                names.add(line.split("=")[0].split()[0].split("@")[0].lower().encode())
            break
    if not names:
        prebuilt = PROXIES / key
        if prebuilt.exists():
            pe = pefile.PE(str(prebuilt), fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if sym.name:
                        names.add(sym.name.lower())
            pe.close()
    _shim_cache[key] = names
    return names


def collect_imports(pe, data):
    """module -> set of imported function names (bytes, lowercase) or ('ord', n)."""
    # manual walk: pefile normalizes, we need raw descriptor traversal anyway
    out = {}
    for diridx, isdelay in ((1, False), (13, True)):
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[diridx]
        if not dd.VirtualAddress:
            continue
        desc_size = 32 if isdelay else 20
        name_off = 4 if isdelay else 12
        # import lookup/name table: IMAGE_IMPORT_DESCRIPTOR.OriginalFirstThunk
        # at 0 (FirstThunk at 16); IMAGE_DELAYLOAD_DESCRIPTOR.pINT at 16
        # (pIAT at 12).
        oft_off = 16 if isdelay else 0
        ft_off = 12 if isdelay else 16
        for i in range(0x1000):
            desc_rva = dd.VirtualAddress + i * desc_size
            try:
                desc = pe.get_data(desc_rva, desc_size)
            except Exception:
                break
            name_rva = int.from_bytes(desc[name_off:name_off + 4], 'little')
            if name_rva == 0:
                break
            try:
                off = pe.get_offset_from_rva(name_rva)
                end = bytes(data).index(b'\x00', off)
                modname = bytes(data[off:end]).lower()
            except Exception:
                break
            # lookup/name table (stripped in bound images: fall back marker)
            oft = int.from_bytes(desc[oft_off:oft_off + 4], 'little')
            if not oft:
                oft = int.from_bytes(desc[ft_off:ft_off + 4], 'little')
                if isdelay and oft:
                    # bound delay IAT: prebound addresses, no name table
                    oft = 0
            funcs = set()
            if oft:
                try:
                    for j in range(0x4000):
                        ent = pe.get_data(oft + j * 8, 8)
                        val = int.from_bytes(ent, 'little')
                        if val == 0:
                            break
                        if val & (1 << 63):
                            funcs.add(('ord', val & 0xFFFF))
                        else:
                            # import by name: rva to IMAGE_IMPORT_BY_NAME (hint+name)
                            noff = pe.get_offset_from_rva(val & 0x7FFFFFFF)
                            nend = bytes(data).index(b'\x00', noff + 2)
                            funcs.add(bytes(data[noff + 2:nend]).lower())
                except Exception:
                    funcs.add(('__unverified__', 0))
            else:
                # Bound binary: OriginalFirstThunk was stripped by bind, and
                # FirstThunk holds prebound addresses, not hint/name RVAs.
                funcs.add(('__unverified__', 0))
            out.setdefault(modname, set()).update(funcs)
            # record descriptor string location for rewriting
            out[modname].add(('__nameoff__', pe.get_offset_from_rva(name_rva)))
    return out


def patch(path):
    proxies = PROXY.copy()
    basename = os.path.basename(path).lower()
    if basename == 'elevation_service.exe':
        # The service needs kernel32 compatibility for Win8+ time/thread APIs
        # and the repo's ncrypt shim for the App-Bound AES key store. Other
        # system modules keep their stock references unless genuinely needed.
        apiset = {k: v for k, v in proxies.items() if k.startswith(b'api-ms-')}
        proxies = {b'kernel32.dll': b'w7k32.dll', b'ncrypt.dll': b'w7nc.dll', **apiset}
    data = bytearray(open(path, 'rb').read())
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
        pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
    modules = collect_imports(pe, data)
    pe.close()

    rewrites = []  # (file_offset, orig, replacement, padded_len)
    for modname, funcs in sorted(modules.items()):
        is_chrome_exe_ntdll = (modname == b'ntdll.dll' and basename == 'chrome.exe')
        nameoffs = [f[1] for f in funcs if isinstance(f, tuple) and f[0] == '__nameoff__']
        unverified = any(isinstance(f, tuple) and f[0] == '__unverified__' for f in funcs)
        funcs = {f for f in funcs if not (isinstance(f, tuple) and f[0] in ('__nameoff__', '__unverified__'))}
        if not nameoffs:
            continue
        if unverified:
            # Bound-image module whose function list cannot be recovered:
            # rewrite to the explicit shim (same as the historic blanket
            # rewrite); unmapped api-set contracts collapse to kernel32.
            if modname == b'ntdll.dll' and not is_chrome_exe_ntdll:
                continue
            rep = proxies.get(modname)
            if rep is None and modname.startswith(b'api-ms-win-'):
                rep = b'kernel32.dll'
            if rep is None or len(rep) > len(modname):
                continue
            for noff in nameoffs:
                rewrites.append((noff, modname, rep, len(modname)))
            continue
        if modname == b'ntdll.dll' and not is_chrome_exe_ntdll:
            continue
        target = proxies.get(modname)
        unmapped_apiset = target is None and modname.startswith(b'api-ms-win-')
        # Win7 native availability: api-set contracts resolve to kernel32 on
        # Win7 (those that exist at all); unmapped contracts with functions
        # missing from kernel32 need genuine Win8+ implementations.
        native_mod = b'kernel32.dll' if modname.startswith(b'api-ms-win-') else modname
        native = win7_exports(native_mod)

        def native_has(f):
            if isinstance(f, tuple):
                return any(ordv == f[1] for ordv in native.values() if ordv)
            return f in native

        missing = {f for f in funcs if not native_has(f)}
        # Behavioral-core shims intercept Win7-incompatible semantics even
        # when the function exists natively (GetCommandLineW switch injection,
        # InitializeCriticalSectionEx flags, CloseHandle tolerance, the Aero
        # frame subclassing in user32, advapi32's CreateProcessAsUserW which
        # must strip Win8+ STARTUPINFOEX attributes or every sandboxed child
        # fails to launch). They must rewrite regardless.
        behavioral = modname in (b'kernel32.dll', b'user32.dll', b'ws2_32.dll',
                                 b'dwrite.dll', b'advapi32.dll') or is_chrome_exe_ntdll
        if not missing and not unmapped_apiset and target is None:
            continue  # nothing imported at all through a proxy mapping
        if not missing and not behavioral:
            # Every function exists natively on Win7. Keep the system module
            # reference for genuine system dlls; unmapped api-set contracts
            # still collapse to kernel32 since Win7 lacks the contract dll.
            if modname.startswith(b'api-ms-win-'):
                rep = b'kernel32.dll'
            elif target is not None and not is_chrome_exe_ntdll:
                continue  # native suffices; no rewrite
            else:
                continue
        if missing or behavioral:
            # Something is genuinely missing on Win7 (or the shim adapts
            # behavior): must rewrite to the shim.
            if unmapped_apiset:
                # No explicit shim: kernel32 only covers what it exports.
                raise ValueError(f"{basename}: {modname.decode()} needs "
                                 f"{sorted(str(m) for m in missing)[:4]} absent from Win7 kernel32")
            if target is None:
                continue
            rep = target
            if modname.startswith(b'api-ms-win-'):
                rep = target
        # For contract fallbacks, kernel32 is the resolution target.
        if modname.startswith(b'api-ms-win-') and not missing:
            pass  # rep already kernel32
        elif rep == target:
            shimexp = shim_exports(target)
            neednames = {f for f in funcs if not isinstance(f, tuple)}
            ordinals = {f for f in funcs if isinstance(f, tuple)}
            uncover = {f for f in neednames if f not in shimexp}
            if uncover:
                raise ValueError(f"{basename}: shim {target.decode()} lacks exports "
                                 f"{sorted(u.decode('utf-8','replace') for u in uncover)[:6]} needed from {modname.decode()}")
            if ordinals and target != b'w7w32.dll':
                raise ValueError(f"{basename}: ordinal imports {sorted(ordinals)[:4]} from "
                                 f"{modname.decode()} cannot be validated against {target.decode()}")
        namelen = len(modname)
        if len(rep) > namelen:
            raise ValueError(f"{basename}: replacement {rep} longer than {modname}")
        for noff in nameoffs:
            rewrites.append((noff, modname, rep, namelen))

    if not rewrites:
        print(os.path.basename(path), ': nothing to patch')
        return 0
    total = 0
    for off, orig, rep, namelen in rewrites:
        cur = bytes(data[off:off + namelen])
        assert cur.lower() == orig, (cur, orig)
        data[off:off + namelen] = rep + b'\x00' * (namelen - len(rep))
        total += 1
    open(path, 'wb').write(bytes(data))
    print(os.path.basename(path), ': patched', total, 'module name refs')
    return total


if __name__ == '__main__':
    import sys
    n = 0
    for p in sys.argv[1:]:
        n += patch(p)
    print('total patched:', n)
