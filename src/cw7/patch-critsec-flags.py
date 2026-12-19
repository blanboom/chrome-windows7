"""Patch crashpad's InitializeCriticalSectionEx flags 0x10000000 -> 0 in
chrome.exe / chrome_elf.dll.

crashpad's CriticalSectionWithDebugInfo resolves InitializeCriticalSectionEx
at runtime via kernel32!GetProcAddress directly, bypassing the w7k32 shim
interception, and passes the Win8.1+ flag 0x10000000. Native Win7 rejects it
with ERROR_INVALID_PARAMETER, spamming debug.log on every process start.
Zeroing the flags is correct on Win7: the critical section is created with
debug info and the call succeeds.

Scans for crashpad's exact call shape (version-resilient):
  xor edx,edx ; mov r8d, 0x10000000 ; call qword [rip+x]
"""
import sys, re

PATTERN = re.compile(rb'\x31\xd2\x41\xb8\x00\x00\x00\x10\xff\x15')

def patch(data, name):
    data = bytearray(data)
    hits = [m.start() for m in PATTERN.finditer(bytes(data))]
    if not hits:
        raise RuntimeError('%s: crashpad critsec pattern not found' % name)
    for off in hits:
        # the immediate 0x10000000 sits 4 bytes into the match
        data[off+4:off+8] = b'\x00\x00\x00\x00'
    return bytes(data)

import os
if __name__ == '__main__':
    src, dst = sys.argv[1], sys.argv[2]
    patched = patch(open(src, 'rb').read(), src)
    open(dst, 'wb').write(patched)
    print('patched critsec flags in', src)
