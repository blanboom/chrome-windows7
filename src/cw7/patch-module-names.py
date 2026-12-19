"""patch import/delay-import module names in chrome binaries: kernel32.dll -> w7k32.dll etc.
Only touches the name strings referenced by import descriptors, never code/data strings."""
import pefile, sys, os, shutil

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

def patch(path):
    proxies = PROXY.copy()
    basename = os.path.basename(path).lower()
    if basename == 'chrome.exe':
        proxies[b'ntdll.dll'] = b'w7nt.dll'
    if basename == 'elevation_service.exe':
        # The service needs kernel32 compatibility for Win8+ time/thread APIs.
        # Its other OS imports already exist on Win7, but the stock ncrypt key
        # store cannot create the AES key used by App-Bound Encryption; use the
        # repo's software-key-store compatible ncrypt shim for that surface.
        # The Win8+ api-set contracts still need rewriting to the repo shims:
        # Win7's System32 apiset copies forward to kernel32 exports that do
        # not exist there.
        apiset = {k: v for k, v in proxies.items() if k.startswith(b'api-ms-')}
        proxies = {b'kernel32.dll': b'w7k32.dll', b'ncrypt.dll': b'w7nc.dll', **apiset}
    data = bytearray(open(path, 'rb').read())
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
        pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
    offsets = []
    for entries in (getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []), getattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT', [])):
        for entry in entries:
            dll = entry.dll.lower()
            if dll in proxies:
                offsets.append((getattr(entry, 'dll_offset', None), dll, len(dll)))
    # pefile entries don't expose dll_offset directly; compute manually below
    if not offsets or offsets[0][0] is None:
        offsets = []
        # walk import descriptors manually using pe structure
        for diridx, isdelay in ((1, False), (13, True)):
            dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[diridx]
            if not dd.VirtualAddress:
                continue
            desc_size = 32 if isdelay else 20
            name_off = 4 if isdelay else 12
            for i in range(0x1000):
                desc_rva = dd.VirtualAddress + i * desc_size
                try:
                    desc = pe.get_data(desc_rva, desc_size)
                except Exception:
                    break
                name_rva = int.from_bytes(desc[name_off:name_off+4], 'little')
                if name_rva == 0:
                    break
                try:
                    name = pe.get_string_at_rva(name_rva) if hasattr(pe, 'get_string_at_rva') else None
                except Exception:
                    name = None
                if name is None:
                    # manual read
                    off = pe.get_offset_from_rva(name_rva)
                    end = bytes(data).index(b'\x00', off)
                    name = bytes(data[off:end])
                nl = name.lower()
                rep = proxies.get(nl)
                if rep is None and nl.startswith(b'api-ms-win-'):
                    # Unmapped api-set contracts name functions that already
                    # live in Win7's kernel32 (the api-set scheme is just a
                    # versioned alias layer); resolve them there directly.
                    # Contracts needing genuine Win8+ implementations stay
                    # covered by the explicit PROXY entries above.
                    rep = b'kernel32.dll'
                    proxies[nl] = rep
                if rep is not None and len(rep) <= len(name):
                    offsets.append((pe.get_offset_from_rva(name_rva), nl, len(name)))
    pe.close()
    if not offsets:
        print(os.path.basename(path), ': nothing to patch')
        return 0
    total = 0
    for off, orig, namelen in offsets:
        rep = proxies[orig]
        assert len(rep) <= namelen
        cur = bytes(data[off:off + namelen])
        assert cur.lower() == orig, (cur, orig)
        newval = rep + b'\x00' * (namelen - len(rep))
        data[off:off + namelen] = newval
        total += 1
    open(path, 'wb').write(bytes(data))
    print(os.path.basename(path), ': patched', total, 'module name refs')
    return total

if __name__ == '__main__':
    n = 0
    for p in sys.argv[1:]:
        n += patch(p)
    print('total patched:', n)
