#!/usr/bin/env python3
"""Patch PE OS/Subsystem version fields to 6.1 in all chrome binaries so the
win7 loader accepts them. Idempotent."""
import struct, sys, os, glob

def patch_pe(path):
    with open(path, 'r+b') as f:
        data = f.read(2)
        if data != b'MZ':
            return 'notmz'
        f.seek(0x3c)
        peoff = struct.unpack('<I', f.read(4))[0]
        f.seek(peoff)
        if f.read(4) != b'PE\x00\x00':
            return 'notpe'
        # COFF header: 20 bytes, then optional header
        # optional header offset = peoff + 24
        optoff = peoff + 24
        f.seek(optoff)
        magic = struct.unpack('<H', f.read(2))[0]
        if magic not in (0x10b, 0x20b):
            return 'badmagic'
        # MajorOperatingSystemVersion at optoff+40, MinorOP +42,
        # MajorSubsystemVersion at +48, MinorSubsystem +50  (same for both pe32/pe32+)
        f.seek(optoff + 40)
        cur = struct.unpack('<HHHHHH', f.read(12))
        majos, minos, majimg, minimg, majsub, minsub = cur
        if majos == 6 and minos == 1 and majsub == 6 and minsub == 1:
            return 'already'
        f.seek(optoff + 40)
        f.write(struct.pack('<HH', 6, 1))      # OS version 6.1
        f.seek(optoff + 48)
        f.write(struct.pack('<HH', 6, 1))      # subsystem version 6.1
        return 'patched %d.%d->6.1' % (majos, minos)

def main(root):
    count = 0
    for path in glob.glob(os.path.join(root, '**', '*.dll'), recursive=True) + \
                glob.glob(os.path.join(root, '**', '*.exe'), recursive=True):
        # skip our own proxies (already 6.0)
        base = os.path.basename(path).lower()
        if base.startswith('w7') or base in ('version.dll', 'ncrypt.dll', 'verorig.dll'):
            continue
        try:
            r = patch_pe(path)
        except Exception as e:
            r = 'err %s' % e
        if r.startswith('patched'):
            count += 1
            print(os.path.basename(path), r)
    print('patched total:', count)

if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'dist/pkg-stage-x64/Chrome-bin')
