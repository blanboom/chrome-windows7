#!/usr/bin/env python3
"""Rebuild w7w32.dll with the complete win7 ws2_32 ordinal surface (1..500 sparse,
gap-filled) plus the cw7 GetAddrInfoExCancel implementation, then rewrite ordinals."""
import json, subprocess, sys, os, struct
import pefile

ROOT = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(ROOT, '..', '..'))
ZIG = os.path.join(REPO, 'tools', 'zig-windows-x86_64-0.13.0', 'zig.exe')
INC = os.path.join(REPO, 'tools', 'zig-windows-x86_64-0.13.0', 'lib', 'libc', 'include', 'any-windows-any')

ordmap = {int(k): v for k, v in json.load(open(os.path.join(REPO, 'tmp', 'ws2ord-full.json'))).items()}
MAXORD = max(ordmap)
print('maxord', MAXORD)

lines = ['LIBRARY w7w32.dll', 'EXPORTS']
lines.append('    GetAddrInfoExCancel=cw7_GetAddrInfoExCancel')
desired = {}
for o in range(1, MAXORD + 1):
    if o in ordmap:
        name = ordmap[o]
        lines.append('    %s=ws2_32.%s' % (name, name))
        desired[o] = name
    else:
        gname = 'gap%d' % o
        lines.append('    %s=ws2_32.WSAGetLastError' % gname)
        desired[o] = gname

defpath = os.path.join(ROOT, 'w7w32.def')
open(defpath, 'w').write('\n'.join(lines) + '\n')
print('def entries:', len(lines) - 2)

out = os.path.join(REPO, 'dist', 'cw7', 'w7w32.dll')
cmd = [ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-shared', '-nostdlib', '-O2', '-s',
       '-I' + INC, '-o', out,
       os.path.join(ROOT, 'cw7impl.c'), defpath,
       '-lkernel32', '-lbcrypt', '-Wl,-e,DllMainCRTStartup']
r = subprocess.run(cmd, capture_output=True, text=True)
print('build rc:', r.returncode)
if r.returncode != 0:
    print(r.stderr[-2000:])
    sys.exit(1)

# ---- rewrite ordinals in place ----
path = out
data = bytearray(open(path, 'rb').read())
pe = pefile.PE(path)
expdir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
eva = expdir.VirtualAddress
edoff = pe.get_offset_from_rva(eva)
fields = struct.unpack('<IIIIIIIIII', bytes(data[edoff + 12:edoff + 52]))
base, nfunc, nname = fields[1], fields[2], fields[3]
eat_rva, npt_rva, not_rva = fields[4], fields[5], fields[6]
print('base', base, 'nfunc', nfunc, 'nname', nname)

eat_off = pe.get_offset_from_rva(eat_rva)
npt_off = pe.get_offset_from_rva(npt_rva)
not_off = pe.get_offset_from_rva(not_rva)

cur_rvas = list(struct.unpack('<' + 'I' * nfunc, bytes(data[eat_off:eat_off + 4 * nfunc])))
names = []
for i in range(nname):
    nrva = struct.unpack('<I', bytes(data[npt_off + 4 * i:npt_off + 4 * i + 4]))[0]
    noff = pe.get_offset_from_rva(nrva)
    end = bytes(data).index(b'\x00', noff)
    names.append(bytes(data[noff:end]).decode())

name2rva = {}
for i in range(nname):
    noidx = struct.unpack('<H', bytes(data[not_off + 2 * i:not_off + 2 * i + 2]))[0]
    name2rva[names[i]] = cur_rvas[noidx]

missing = [fn for fn in set(desired.values()) if fn not in name2rva]
if missing:
    print('FATAL: not exported:', missing[:8])
    sys.exit(1)

total_slots = MAXORD + 1  # slot MAXORD+1 = ordinal MAXORD+1 for GetAddrInfoExCancel
assert total_slots <= nfunc, (total_slots, nfunc)
for o in range(1, MAXORD + 1):
    struct.pack_into('<I', data, eat_off + 4 * (o - 1), name2rva[desired[o]])
struct.pack_into('<I', data, eat_off + 4 * MAXORD, name2rva['GetAddrInfoExCancel'])

name2ord = {fn: o for o, fn in desired.items()}
name2ord['GetAddrInfoExCancel'] = MAXORD + 1
for i in range(nname):
    o = name2ord.get(names[i], MAXORD + 1)
    struct.pack_into('<H', data, not_off + 2 * i, o - 1)

with open(path, 'r+b') as f:
    f.seek(0)
    f.write(bytes(data))
print('patched ordinals in place')

# verify
pe2 = pefile.PE(path)
got = {}
for s in pe2.DIRECTORY_ENTRY_EXPORT.symbols:
    if s.name:
        got[s.ordinal] = s.name.decode()
bad = 0
for o, want in ordmap.items():
    if got.get(o) != want:
        print('ord', o, 'want', want, 'got', got.get(o))
        bad += 1
print('mismatches:', bad, '| ord1:', got.get(1), '| ord120:', got.get(120), '| ord178:', got.get(178), '| ord500:', got.get(500))
print('names exported:', sum(1 for s in pe2.DIRECTORY_ENTRY_EXPORT.symbols if s.name))
