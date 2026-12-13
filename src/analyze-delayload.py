"""comprehensive: enumerate chrome.dll/chrome_elf.dll delay-load imports,
subtract functions available on win7 (via vxkex kx*.dll exports, system dlls
documented win7 exports, g_fixes shim entries, api-ms stubs) — print what is
still missing."""
import struct, sys, os, re

def parse_pe(path):
    f = open(path, 'rb').read()
    pe = struct.unpack('<I', f[0x3c:0x40])[0]
    opt = pe + 24
    magic = struct.unpack('<H', f[opt:opt+2])[0]
    is64 = magic == 0x20b
    dd = opt + (112 if is64 else 96)
    nsec = struct.unpack('<H', f[pe+6:pe+8])[0]
    sec_off = opt + 240
    secs = []
    for i in range(nsec):
        s = sec_off + i*40
        va, vs, raw, ptr = struct.unpack('<IIII', f[s+8:s+24])
        secs.append((va, max(vs, raw), ptr))
    def r2o(rva):
        for va, sz, ptr in secs:
            if va <= rva < va+sz:
                return ptr + rva - va
        return None
    return f, is64, dd, r2o

def exports(path):
    try:
        f, is64, dd, r2o = parse_pe(path)
        er, es = struct.unpack('<II', f[dd:dd+8])
        if not er:
            return set()
        off = r2o(er)
        n_names = struct.unpack('<I', f[off+24:off+28])[0]
        npt = struct.unpack('<I', f[off+32:off+36])[0]
        out = set()
        for i in range(n_names):
            nr = struct.unpack('<I', f[npt0+ i*4:npt0+i*4+4])[0] if False else 0
        aon = struct.unpack('<I', f[off+32:off+36])[0]
        for i in range(n_names):
            no = r2o(struct.unpack('<I', f[aon+i*4:aon+i*4+4])[0])
            if no:
                end = f.index(b'\x00', no)
                out.add(f[no:end].decode('ascii', 'replace'))
        return out
    except Exception:
        return set()

def delay_imports(path):
    f, is64, dd, r2o = parse_pe(path)
    pe = struct.unpack('<I', f[0x3c:0x40])[0]
    opt = pe + 24
    imgbase = struct.unpack('<Q', f[opt+24:opt+32])[0] if is64 else struct.unpack('<I', f[opt+28:opt+32])[0]
    dr, ds = struct.unpack('<II', f[dd+13*8:dd+13*8+8])
    res = {}
    if not dr:
        return res
    off = r2o(dr)
    while off:
        grAttrs, grName, grHmod, grIAT, grINT, grBIAT, grUINT, grTime = struct.unpack('<IIIIIIII', f[off:off+32])
        if grName == 0:
            break
        isrva = grAttrs & 1
        def toff(v):
            return r2o(v) if isrva else r2o(v - imgbase)
        no = toff(grName)
        end = f.index(b'\x00', no)
        dll = f[no:end].decode('ascii', 'replace').lower()
        names = []
        iat_off = toff(grINT)
        ptrsz = 8 if is64 else 4
        fmt = '<Q' if is64 else '<I'
        idx = 0
        while iat_off:
            val = struct.unpack(fmt, f[iat_off+idx*ptrsz:iat_off+idx*ptrsz+ptrsz])[0]
            if val == 0:
                break
            if is64:
                ordflag = 0x8000000000000000
                hintmask = 0xffffffff
            else:
                ordflag = 0x80000000
                hintmask = 0xffffffff
            if not (val & ordflag):
                vv = val & 0xffffffffffffffff if is64 else val & 0xffffffff
                no2 = r2o(vv) if isrva else r2o(vv - imgbase)
                if no2:
                    try:
                        end2 = f.index(b'\x00', no2+2)
                        names.append(f[no2+2:end2].decode('ascii', 'replace'))
                    except Exception:
                        pass
            else:
                names.append('#ordinal')
            idx += 1
        res[dll] = names
        off += 32
    return res

def gfixes_names():
    src = open('src/win7-fix/win7fix.c').read()
    out = {}
    for m in re.finditer(r'\{"([^"]+)","([^"]+)"', src):
        out.setdefault(m.group(1).lower(), set()).add(m.group(2))
    return out

def main():
    targets = ['tmp/chrome.dll', 'tmp/chrome_elf.dll']
    fixes = gfixes_names()
    # collect vxkex exports as 'available' for redirected dlls
    kxexp = {}
    for dll in os.listdir('tmp/vxkex-extract/Kex64'):
        if dll.endswith('.dll'):
            kxexp[dll.lower()] = exports('tmp/vxkex-extract/Kex64/' + dll)
    # redirect table from kexdll strings: system dll -> kx dll
    redir = {
        'kernel32.dll': ['kxbase', 'kxnt'], 'ntdll.dll': ['kxnt'], 'user32.dll': ['kxuser'],
        'ole32.dll': ['kxcom'], 'combase.dll': ['kxcom'], 'bcrypt.dll': ['kxcryp'],
        'bcryptprimitives.dll': ['kxcryp'], 'ncrypt.dll': ['kxcryp'], 'msvcrt.dll': ['kxcrt'],
        'ucrtbase.dll': ['kxcrt'], 'shcore.dll': ['kxuser'], 'dxgi.dll': ['kxdx'],
        'd3d11.dll': ['kxdx'], 'd3d12.dll': ['kxdx'], 'dcomp.dll': ['kxdx'],
        'mfplat.dll': ['kxmi'], 'powrprof.dll': ['kxbase'], 'userenv.dll': ['kxadvapi'],
        'advapi32.dll': ['kxadvapi'], 'secur32.dll': ['kxschanl'], 'sspicli.dll': ['kxschanl'],
        'schannel.dll': ['kxschanl'], 'wtsapi32.dll': ['kxuser'], 'xinput1_4.dll': ['kxuser'],
        'version.dll': [], 'kernelbase.dll': ['kxbase'], 'cfgmgr32.dll': ['kxnt'],
        'winhttp.dll': ['kxnet'], 'wininet.dll': ['kxnet'], 'netapi32.dll': ['kxadvapi'],
        'uiautomationcore.dll': ['kxuia'], 'tbs.dll': [], 'webio.dll': ['kxnet'],
    }
    # stub dlls in appdir provide these api sets
    stubs = {}
    for f in os.listdir('dist/pkg-stage-x64/VxKexPatches'):
        if f.startswith('api-') and f.endswith('.dll'):
            stubs[f.lower()] = exports('dist/pkg-stage-x64/VxKexPatches/' + f)
    for t in targets:
        if not os.path.exists(t):
            continue
        print('===', t)
        di = delay_imports(t)
        for dll, names in sorted(di.items()):
            missing = []
            fixed = fixes.get(dll, set())
            avail = set()
            for kx in redir.get(dll, []):
                avail |= kxexp.get(kx + '.dll', set())
            avail |= stubs.get(dll, set())
            for n in names:
                if n == '#ordinal':
                    continue
                if n in fixed or n in avail:
                    continue
                missing.append(n)
            if missing:
                print(' ', dll, len(missing), 'unresolved:', missing[:12])
main()
