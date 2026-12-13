"""Enumerate all imports (static+delay) of chrome binaries, group by dll."""
import pefile, sys, json, os, glob

def imports_of(path):
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'], pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
    out = {}
    for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
        dll = entry.dll.decode().lower()
        out.setdefault(dll, set())
        for imp in entry.imports:
            if imp.name:
                out[dll].add(imp.name.decode())
            else:
                out[dll].add('#ord%d' % imp.ordinal)
    dl = {}
    for entry in getattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT', []):
        dll = entry.dll.decode().lower()
        dl.setdefault(dll, set())
        for imp in entry.imports:
            if imp.name:
                dl[dll].add(imp.name.decode())
            else:
                dl[dll].add('#ord%d' % imp.ordinal)
    pe.close()
    return out, dl

result = {}
verdir = glob.glob('dist/pkg-stage-x64/Chrome-bin/1*')[0]
targets = ['dist/pkg-stage-x64/Chrome-bin/chrome.exe',
           os.path.join(verdir, 'chrome.dll'),
           os.path.join(verdir, 'chrome_elf.dll')]
for t in targets:
    if not os.path.exists(t):
        print('missing', t); continue
    st, dl = imports_of(t)
    result[os.path.basename(t)] = {
        'static': {k: sorted(v) for k, v in st.items()},
        'delay': {k: sorted(v) for k, v in dl.items()},
    }
    print(os.path.basename(t), 'static dlls:', len(st), 'delay dlls:', len(dl))
json.dump(result, open('tmp/chrome-imports.json', 'w'), indent=1)
print('written tmp/chrome-imports.json')
# summary of dll names
alldlls = set()
for mod in result.values():
    alldlls.update(mod['static'].keys())
    alldlls.update(mod['delay'].keys())
print(sorted(alldlls))
