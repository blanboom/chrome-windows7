"""simulate win7 loader resolution of chrome binaries after module-name patching.
checks every static import resolves: dll findable + function exported."""
import pefile, os, glob, json, sys

def exports_of(path):
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        out = {}
        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
            expdir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
            eva, evs = expdir.VirtualAddress, expdir.Size
            for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if e.name:
                    fwd = None
                    if eva <= e.address < eva + evs:
                        fwd = pe.get_data(e.address, 80).split(b'\x00')[0].decode(errors='replace')
                    out[e.name.decode()] = fwd
        pe.close()
        return out
    except Exception as x:
        return {}

# available dll universe: win7 system32 + chrome app dir (patched install layout)
SYS = {}
for f in glob.glob('tmp/win7sys/*'):
    SYS[os.path.basename(f).lower()] = f

APP = 'dist/pkg-stage-x64/Chrome-bin'
VER = glob.glob(APP + '/1*')[0]
appdlls = {}
for d in (APP, VER):
    for f in glob.glob(d + '/*.dll'):
        appdlls[os.path.basename(f).lower()] = f
# cw7 proxies land in both dirs at install time
for f in glob.glob('dist/cw7/*.dll'):
    n = os.path.basename(f).lower()
    if n == 'ncrypt-win7-x64.dll':
        n = 'ncrypt.dll'
    if n == 'version-fix.dll':
        n = 'version.dll'
    appdlls[n] = f
appdlls['verorig.dll'] = 'tmp/win7sys/version.dll'

def find_dll(name):
    name = name.lower()
    if name in appdlls:
        return appdlls[name], 'app'
    if name in SYS:
        return SYS[name], 'sys'
    return None, None

def resolve_chain(dllname, func, depth=0):
    """returns error string or None if resolvable"""
    if depth > 4:
        return 'chain too deep'
    path, where = find_dll(dllname)
    if not path:
        return 'dll not found: ' + dllname
    ex = exports_of(path)
    if func not in ex:
        return '%s!%s missing (in %s)' % (dllname, func, path)
    fwd = ex[func]
    if fwd and '.' in fwd:
        tdll, tfn = fwd.split('.', 1)
        tdllname = tdll.lower()
        if not tdllname.endswith('.dll'):
            tdllname += '.dll'
        return resolve_chain(tdllname, tfn, depth + 1)
    return None

fails = []
for target in [APP + '/chrome.exe', VER + '/chrome.dll', VER + '/chrome_elf.dll']:
    pe = pefile.PE(target, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
        dll = entry.dll.decode()
        for imp in entry.imports:
            if not imp.name:
                fails.append((target, dll, '<ordinal%d>' % imp.ordinal, 'ordinal import unhandled'))
                continue
            fn = imp.name.decode()
            err = resolve_chain(dll, fn)
            if err:
                fails.append((target, dll, fn, err))
    pe.close()

print('static resolution failures:', len(fails))
seen = set()
for t, dll, fn, err in fails:
    k = (dll, fn, err)
    if k in seen: continue
    seen.add(k)
    print('  ', os.path.basename(t), dll + '!' + fn, '::', err)
if not fails:
    print('STATIC CHAIN FULLY RESOLVABLE')
