"""Compare chrome imports vs win7 dll exports -> the exact missing API surface."""
import pefile, json, os, glob

def exports_of(path):
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        out = set()
        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
            for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if e.name:
                    out.add(e.name.decode())
                else:
                    out.add('#ord%d' % (e.ordinal or 0))
        pe.close()
        return out
    except Exception:
        return set()

imports = json.load(open('tmp/chrome-imports.json'))

# win7 export table
w7 = {}
for f in glob.glob('tmp/win7sys/*'):
    w7[os.path.basename(f).lower()] = exports_of(f)
print('win7 dlls parsed:', len(w7))

# also our own provided dlls (stubs + ncrypt shim) count as available
for f in glob.glob('dist/pkg-stage-x64/VxKexPatches/api-*.dll') + ['dist/pkg-stage-x64/VxKexPatches/d3d12.dll', 'dist/pkg-stage-x64/VxKexPatches/dcomp.dll', 'dist/pkg-stage-x64/VxKexPatches/ncrypt-win7-x64.dll']:
    name = os.path.basename(f).lower()
    if name == 'ncrypt-win7-x64.dll':
        name = 'ncrypt.dll'
    w7.setdefault(name, set())
    w7[name] |= exports_of(f)

# aggregate needed per dll across all 3 modules
needed = {}
delay_needed = {}
for mod, data in imports.items():
    for kind, store in (('static', needed), ('delay', delay_needed)):
        for dll, funcs in data[kind].items():
            store.setdefault(dll, set()).update(funcs)

report = {'static_missing': {}, 'delay_missing': {}, 'dlls_entirely_missing': []}
for dll, funcs in sorted(needed.items()):
    if dll in ('chrome_elf.dll',):
        continue
    if dll not in w7:
        report['dlls_entirely_missing'].append(('static', dll, sorted(funcs)))
        report['static_missing'][dll] = sorted(funcs)
        continue
    missing = sorted(f for f in funcs if not f.startswith('#ord') and f not in w7[dll])
    if missing:
        report['static_missing'][dll] = missing
for dll, funcs in sorted(delay_needed.items()):
    if dll not in w7:
        report['delay_missing'][dll] = sorted(funcs) + ['<DLL ITSELF MISSING>']
        continue
    missing = sorted(f for f in funcs if not f.startswith('#ord') and f not in w7[dll])
    if missing:
        report['delay_missing'][dll] = missing

json.dump(report, open('tmp/gap-report.json', 'w'), indent=1)
print('=== STATIC missing (load-blocking) ===')
tot = 0
for dll, funcs in report['static_missing'].items():
    print(dll, len(funcs))
    tot += len(funcs)
print('total static missing funcs:', tot)
print('=== DELAY missing ===')
tot2 = 0
for dll, funcs in report['delay_missing'].items():
    print(dll, len(funcs))
    tot2 += len(funcs)
print('total delay missing funcs:', tot2)
