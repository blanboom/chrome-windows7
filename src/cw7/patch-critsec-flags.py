"""Patch crashpad's InitializeCriticalSectionEx flags 0x10000000 -> 0 in
chrome.exe / chrome_elf.dll (159.0.8154.108).

crashpad's CriticalSectionWithDebugInfo resolves InitializeCriticalSectionEx
at runtime via kernel32!GetProcAddress directly, bypassing the w7k32 shim
interception, and passes the Win8.1+ flag 0x10000000. Native Win7 rejects it
with ERROR_INVALID_PARAMETER, spamming debug.log on every process start.
Zeroing the flags is correct on Win7: the critical section is created with
debug info and the call succeeds.

Only the two sites with crashpad's exact call shape are patched:
  xor edx,edx ; mov r8d, 0x10000000 ; call qword [rip+x]
"""
import sys, struct

PATCHES = {
    'chrome.exe': [0xbd8a3],
    'chrome_elf.dll': [0x920c7],
}

def patch(data, name):
    data = bytearray(data)
    for off in PATCHES.get(os.path.basename(name), []):
        pre = bytes(data[off-2:off])
        if pre != b'\x41\xb8':
            raise RuntimeError('%s: bytes before 0x%x are %s, expected 41b8 (mov r8d)' % (name, off, pre.hex()))
        cur = bytes(data[off:off+4])
        if cur != b'\x00\x00\x00\x10':
            raise RuntimeError('%s: bytes at 0x%x are %s, expected 00000010' % (name, off, cur.hex()))
        data[off:off+4] = b'\x00\x00\x00\x00'
    return bytes(data)

import os
if __name__ == '__main__':
    src, dst = sys.argv[1], sys.argv[2]
    patched = patch(open(src, 'rb').read(), src)
    open(dst, 'wb').write(patched)
    print('patched critsec flags in', src)
