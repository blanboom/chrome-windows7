"""rewrite the export table of w7w32.dll in place so ordinals match real ws2_32.
lld assigns ordinals alphabetically; we rearrange EAT + NameOrdinals after build."""
import pefile, json, struct, sys

path = 'dist/cw7/w7w32.dll'
ordmap = {int(k): v for k, v in json.load(open('tmp/ws2ord.json')).items()}
MAXORD = 115

data = bytearray(open(path, 'rb').read())
pe = pefile.PE(path)
expdir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
eva = expdir.VirtualAddress

# parse the export directory structure offsets
# IMAGE_EXPORT_DIRECTORY: 40 bytes
edoff = pe.get_offset_from_rva(eva)
fields = struct.unpack('<IIIIIIIIII', bytes(data[edoff + 12:edoff + 52]))
base, nfunc, nname = fields[1], fields[2], fields[3]
eat_rva, npt_rva, not_rva = fields[4], fields[5], fields[6]
print('base', base, 'nfunc', nfunc, 'nname', nname)

# current exports: name -> function RVA (as currently in EAT)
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
print('names count', len(names))

# desired: ordinal o (1..MAXORD) -> function name
desired = {}
for o in range(1, MAXORD + 1):
    desired[o] = ordmap.get(o, 'WSAGetLastError')

# map function name -> its current EAT rva
name2rva = {}
for i in range(nname):
    noidx = struct.unpack('<H', bytes(data[not_off + 2 * i:not_off + 2 * i + 2]))[0]
    name2rva[names[i]] = cur_rvas[noidx]

missing = [fn for fn in set(desired.values()) if fn not in name2rva]
if missing:
    print('FATAL: functions not exported by current dll:', missing[:8])
    sys.exit(1)

# rewrite EAT: index (o-1) gets rva of desired function
total_slots = MAXORD + 1  # slot MAXORD+1=ordinal 116 for GetAddrInfoExCancel
assert total_slots <= nfunc, (total_slots, nfunc)
for o in range(1, MAXORD + 1):
    rva = name2rva[desired[o]]
    struct.pack_into('<I', data, eat_off + 4 * (o - 1), rva)
# last slot: GetAddrInfoExCancel keeps its own rva
struct.pack_into('<I', data, eat_off + 4 * MAXORD, name2rva['GetAddrInfoExCancel'])

# rewrite NameOrdinals: for each sorted name, its desired ordinal-1
name2ord = {}
for o, fn in desired.items():
    name2ord.setdefault(fn, o)  # first occurrence ordinal for dup fillers
name2ord['GetAddrInfoExCancel'] = MAXORD + 1
# names NOT in the ordinal map (name-only exports like getaddrinfo/freeaddrinfo):
# assign them unused slots above MAXORD+1, preserving their original forwarder rvas.
extra_ord = MAXORD + 2
for i in range(nname):
    nm = names[i]
    o = name2ord.get(nm)
    if o is None:
        while extra_ord in [x for x in name2ord.values()]:
            extra_ord += 1
        assert extra_ord <= nfunc, (extra_ord, nfunc)
        o = extra_ord
        name2ord[nm] = o
        # restore this name's original rva into its dedicated slot
        struct.pack_into('<I', data, eat_off + 4 * (o - 1), name2rva[nm])
        extra_ord += 1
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
for o in range(1, MAXORD + 1):
    want = ordmap.get(o)
    if want and got.get(o) != want:
        print('ord', o, 'want', want, 'got', got.get(o))
        bad += 1
print('verification mismatches:', bad)
print('sample: ord 23 =', got.get(23), '| ord 115 =', got.get(115), '| ord 111 =', got.get(111))
