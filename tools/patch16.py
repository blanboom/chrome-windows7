import struct
d = bytearray(open('tmp/chrome-patched15.dll', 'rb').read())
peoff = struct.unpack('<I', d[0x3c:0x40])[0]
optstart = peoff + 24
secm = optstart + struct.unpack('<H', d[peoff+20:peoff+22])[0]
nsec = struct.unpack('<H', d[peoff+6:peoff+8])[0]
secs = []
for i in range(nsec):
    off = secm + i * 40
    vsize, vaddr, rawsize, rawoff = struct.unpack('<IIII', d[off+8:off+24])
    secs.append((vaddr, vsize, rawoff, rawsize))
def r2o(rva):
    for vaddr, vsize, rawoff, rawsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return rawoff + (rva - vaddr)
# the jne at 0xe59055 is 6-byte jcc32 (0f 85 xx xx xx xx) — verify
fo = r2o(0xe59055)
print('bytes at e59055:', d[fo:fo+8].hex())
if d[fo] == 0x0f and d[fo+1] == 0x85:
    for k in range(6):
        d[fo+k] = 0x90
    open('tmp/chrome-patched16.dll', 'wb').write(d)
    print('patched16 written')
else:
    print('unexpected, abort')
