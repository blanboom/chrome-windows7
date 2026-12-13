#!/usr/bin/env python3
"""Patch PE OS/subsystem version fields to Windows 7 (6.1)."""
import struct, sys, hashlib
from pathlib import Path

def patch(path):
    p = Path(path)
    data = bytearray(p.read_bytes())
    if data[:2] != b'MZ':
        raise ValueError('not a PE file')
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    if data[pe:pe+4] != b'PE\0\0':
        raise ValueError('bad PE signature')
    opt = pe + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError(f'unknown optional header magic {magic:x}')
    before = data[:]
    # IMAGE_OPTIONAL_HEADER: OS version at +40/+42, subsystem version at +48/+50.
    struct.pack_into('<HH', data, opt + 40, 6, 1)
    struct.pack_into('<HH', data, opt + 48, 6, 1)
    if data == before:
        print(f'{p}: already 6.1')
    else:
        p.write_bytes(data)
        print(f'{p}: patched OS/subsystem version to 6.1')
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    print(f'{p}: sha256={digest}')

if __name__ == '__main__':
    for arg in sys.argv[1:]:
        patch(arg)
