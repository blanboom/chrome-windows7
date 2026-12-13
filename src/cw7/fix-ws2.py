"""regenerate w7w32.dll with correct ordinal layout.
chrome imports ws2_32 mostly BY ORDINAL, so the proxy must export at the same
ordinals as the real ws2_32. lld assigns ordinals sequentially in def order,
so emit entries sorted by original ordinal, filling gaps with a harmless forward."""
import json, subprocess, sys, os

ZIG = 'tools/zig-windows-x86_64-0.13.0/zig.exe'
ordmap = {int(k): v for k, v in json.load(open('tmp/ws2ord.json')).items()}

# ordinals chrome actually imports (from verify-chain finding: 1-23ish, 57, 111, 115)
# be safe: emit everything up to the max ordinal in the win7 map that chrome could touch
maxord = 115  # highest ordinal observed in chrome's imports
lines = ['LIBRARY w7w32', 'EXPORTS']
for o in range(1, maxord + 1):
    fn = ordmap.get(o)
    if fn is None:
        fn = 'WSAGetLastError'  # gap filler; never imported by chrome
    lines.append('    %s=ws2_32.%s' % (fn, fn))
# named-only import implemented locally; ordinal position irrelevant (imported by name)
lines.append('    GetAddrInfoExCancel=cw7_GetAddrInfoExCancel')
open('dist/cw7/w7w32.dll.def', 'w').write('\n'.join(lines) + '\n')

cmd = [ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-shared', '-nostdlib',
       '-fno-stack-protector', '-O2', '-s',
       '-Itools/zig-windows-x86_64-0.13.0/lib/libc/include/any-windows-any',
       '-o', 'dist/cw7/w7w32.dll', 'src/cw7/cw7impl.c', 'dist/cw7/w7w32.dll.def',
       '-lkernel32', '-lbcrypt', '-lws2_32', '-Wl,-e,DllMainCRTStartup']
r = subprocess.run(cmd, capture_output=True, text=True)
if r.returncode != 0:
    print('BUILD FAIL')
    print(r.stderr[-1500:])
    sys.exit(1)

# verify ordinal layout
import pefile
pe = pefile.PE('dist/cw7/w7w32.dll')
m = {}
for s in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    if s.name:
        m[s.ordinal] = s.name.decode()
ok = True
for o, fn in sorted((k, v) for k, v in ordmap.items() if k <= maxord):
    if m.get(o) != fn:
        print('MISMATCH ord', o, 'want', fn, 'got', m.get(o))
        ok = False
print('ordinal layout correct:', ok, '| total exports:', len(m))
print('has GetAddrInfoExCancel:', 'GetAddrInfoExCancel' in m.values())
