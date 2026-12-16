#!/usr/bin/env python3
"""Post-process vkremote_icd.dll for Windows 7 compatibility.

The Windows-gnu Rust toolchain links several Win8+/Win10-only imports that do
not exist on Windows 7, preventing the ICD from loading at all:
  - bcryptprimitives.dll!ProcessPrng (Win10+) -> redirected to the w7bcryptprimitiv.dll shim
  - kernel32!GetSystemTimePreciseAsFileTime (Win8+) -> remapped to GetSystemTimeAsFileTime
    (same signature, slightly coarser timer precision, present since WinXP)

Both patches are length-preserving binary rewrites of the import name strings.
"""
import sys

def patch(data: bytes) -> bytes:
    n0 = data.count(b'bcryptprimitives.dll')
    data = data.replace(b'bcryptprimitives.dll', b'w7bcryptprimitiv.dll')  # both 20 chars
    old = b'GetSystemTimePreciseAsFileTime\x00'
    rep = b'GetSystemTimeAsFileTime\x00' + b'\x00' * (len(old) - len(b'GetSystemTimeAsFileTime\x00'))
    n1 = data.count(old)
    data = data.replace(old, rep)
    n2 = data.count(b'GetHostNameW\x00')
    data = data.replace(b'GetHostNameW\x00', b'gethostname\x00\x00')  # Win8+ -> legacy ws2_32 export present since WinXP
    print(f'patched: bcryptprimitives refs {n0}, GetSystemTimePreciseAsFileTime refs {n1}, GetHostNameW refs {n2}')
    assert data.count(b'bcryptprimitives.dll') == 0
    assert data.count(b'GetSystemTimePreciseAsFileTime') == 0
    return data

if __name__ == '__main__':
    src = sys.argv[1] if len(sys.argv) > 1 else 'target/x86_64-pc-windows-gnu/release/vkremote_icd.dll'
    dst = sys.argv[2] if len(sys.argv) > 2 else src
    data = open(src, 'rb').read()
    open(dst, 'wb').write(patch(data))
    print('wrote', dst)
