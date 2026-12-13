"""generate def files for proxy dlls and build them with zig.
proxy scheme: chrome binaries get import module names patched to w7*.dll;
each proxy implements missing funcs (from cw7impl.c) and forwards the rest."""
import json, os, subprocess, sys

ZIG = 'tools/zig-windows-x86_64-0.13.0/zig.exe'
OUT = 'dist/cw7'
os.makedirs(OUT, exist_ok=True)

# module -> proxy name (must fit in original name length incl null)
PROXY = {
    'kernel32.dll': 'w7k32.dll',
    'ws2_32.dll': 'w7w32.dll',
    'advapi32.dll': 'w7a32.dll',
    'user32.dll': 'w7u32.dll',
    'userenv.dll': 'w7uen.dll',
    'netapi32.dll': 'w7n32.dll',
    'ole32.dll': 'w7o.dll',
    'winhttp.dll': 'w7wh.dll',
    'mfplat.dll': 'w7mf.dll',
    'tbs.dll': 'w7t.dll',
    'uiautomationcore.dll': 'w7uia.dll',
    'bcryptprimitives.dll': 'w7bp.dll',
}
for orig, prox in PROXY.items():
    assert len(prox) <= len(orig), (orig, prox)

imp = json.load(open('tmp/chrome-imports.json'))
gap = json.load(open('tmp/gap-report.json'))

# full imported set per module (static+delay, all three binaries)
need = {}
for mod, data in imp.items():
    for kind in ('static', 'delay'):
        for dll, funcs in data[kind].items():
            need.setdefault(dll, set()).update(funcs)

implemented = {}  # dll -> funcs we implement
for dll, funcs in gap['static_missing'].items():
    implemented.setdefault(dll, set()).update(funcs)
for dll, funcs in gap['delay_missing'].items():
    implemented.setdefault(dll, set()).update(f for f in funcs if not f.startswith('<'))

# functions that exist on win7 but with reduced semantics; we override with
# our own implementations instead of forwarding
OVERRIDES = {
    'user32.dll': {'CreateWindowExW'},
    'advapi32.dll': {'CreateProcessAsUserW','CreateProcessWithTokenW'},
    'kernel32.dll': {'GetCommandLineW','AssignProcessToJobObject','CreateJobObjectW','SetInformationJobObject','IsProcessInJob','QueryInformationJobObject','InitializeCriticalSectionEx','CreateProcessW','SetHandleInformation','CloseHandle','CreateFileMappingW','DuplicateHandle','InitializeProcThreadAttributeList','UpdateProcThreadAttribute','DeleteProcThreadAttributeList','GetProcAddress','VirtualAlloc','VirtualFree','MapViewOfFile','ExitProcess','TerminateProcess','RaiseException'},
}

OVERRIDES['kernel32.dll'].add('LoadLibraryExW')

built = []
for dll, proxy in PROXY.items():
    funcs = sorted(need.get(dll, []))
    impl = implemented.get(dll, set()) | OVERRIDES.get(dll, set())
    lines = ['LIBRARY ' + proxy[:-4], 'EXPORTS']
    nimpl = nfwd = 0
    for f in funcs:
        if f.startswith('#ord'):
            if dll == 'ws2_32.dll' and f in ('#ord57', '#ord111', '#ord115'):
                ordnames = {'#ord57': 'gethostname', '#ord111': 'WSAGetLastError', '#ord115': 'WSAStartup'}
                lines.append('    ord%sx=ws2_32.%s @%s NONAME' % (f[4:], ordnames[f], f[4:]))
                nfwd += 1
            else:
                print('WARN ordinal import in', dll, f)
            continue
        if f in impl:
            lines.append('    %s=cw7_%s' % (f, f))
            nimpl += 1
        else:
            lines.append('    %s=%s.%s' % (f, dll[:-4], f))
            nfwd += 1
    if dll == 'ws2_32.dll':
        # export every name in the ws2_32 ordinal map as a forwarder; after the
        # build, patch-ordinals.py rearranges the EAT so ordinal slots match.
        ordmap = json.load(open('tmp/ws2ord.json'))
        have = set()
        for l in lines[2:]:
            have.add(l.strip().split('=')[0])
        for fn in sorted(set(ordmap.values()) | {'GetAddrInfoExCancel'}):
            if fn not in have:
                lines.append('    %s=ws2_32.%s' % (fn, fn))
                nfwd += 1
    defpath = os.path.join(OUT, proxy + '.def')
    open(defpath, 'w').write('\n'.join(lines) + '\n')
    outdll = os.path.join(OUT, proxy)
    cmd = [ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-shared', '-nostdlib',
           '-fno-stack-protector', '-O2', '-s',
           '-Itools/zig-windows-x86_64-0.13.0/lib/libc/include/any-windows-any',
           '-o', outdll, 'src/cw7/cw7impl.c', defpath,
           '-lkernel32', '-lbcrypt', '-lws2_32', '-Wl,-e,DllMainCRTStartup']
    if dll == 'user32.dll':
        cmd.extend(['-DCW7_USER32', '-luser32', '-lcomctl32'])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print('BUILD FAIL', proxy)
        print(r.stderr[-2000:])
        sys.exit(1)
    built.append((proxy, nimpl, nfwd))
    print('built', proxy, 'impl', nimpl, 'fwd', nfwd)

print('done', len(built))
