"""Shrink PartitionAlloc's randomized reserve-hint mask for Win7's 8TB user
address space. Stock chrome randomizes reserve bases across the Win10 128TB
range using mask 0x7fffffff0000 (bits 16..46). On Win7 only 8TB of user VA
exists, so most probes fail with ERROR_INVALID_PARAMETER/ACCESS_DENIED; the
thunk records GetLastError into a sticky global and the startup error check
then deliberately kills the child process (int3 at chrome.exe+0x2f2ff9) even
though the null-base fallback reserve succeeded. Masking the random base into
[2GB, ~4TB) keeps probes inside the valid range with plenty of entropy."""
import struct, sys

OLD = struct.pack('<Q', 0x7fffffff0000)
NEW = struct.pack('<Q', 0x3fffffff0000)

def patch_pa_mask(path):
    data = bytearray(open(path, 'rb').read())
    count = 0
    for opc in (b'\x48\xbd', b'\x48\xb8', b'\x49\xbf', b'\x48\xbb'):
        pat = opc + OLD
        i = 0
        while True:
            j = bytes(data).find(pat, i)
            if j < 0:
                break
            data[j+2:j+10] = NEW
            count += 1
            print('%s: patched movabs mask at file offset 0x%x' % (path, j))
            i = j + 1
    if count:
        open(path, 'wb').write(bytes(data))
    else:
        print('%s: no mask sites found (already patched?)' % path)
    return count

if __name__ == '__main__':
    sys.exit(0 if patch_pa_mask(sys.argv[1]) else 1)
