#!/usr/bin/env python3
"""Apply Chrome-on-Win7 compatibility patches to official binaries.

The Chrome patch is version/offset specific to Chrome 159.0.8154.59 x86.
It redirects CreateAltWindowStation to a small code cave that synthesizes a
process-unique window-station name on Windows 7, which lacks unnamed window
stations. VxKex patches disable forced --no-sandbox injection, tolerate
unsupported process attributes, and disable the realtime API-set redirect so
redistributable shim DLLs in the application directory can resolve instead.
"""
import hashlib
import struct
import sys
from pathlib import Path

CHROME_CALLSITE_OFF = 0x0C216C0C
CHROME_CAVE_OFF = 0x0DC3AE46
CHROME_CALLSITE_ORIG = bytes.fromhex('5368080000805656ff156c75851f')
CHROME_CALLSITE_PATCH = bytes.fromhex('e93542a201909090909090909090')
CHROME_CAVE_CODE = bytes.fromhex(
    'ff1528c7781f6a406a0050ff15fcc7781f85c0746a89c689c7'
    'c70773006200c747046f007800c747085f007700c7470c7300'
    '7400c7471061005f0083c714ff1544c6781fb90400000089c2'
    'c1ea0c83e20f83fa0a720583c237eb0383c23066891783c702'
    'c1e004e2e066c70700005368080000806a0056ff156c75851f'
    'eb0231c0e94ebd5dfe'
)

KXBASE_OFF = 0x2585
KXBASE_ORIG = bytes.fromhex('83f832')
KXBASE_PATCH = bytes.fromhex('31c090')

KXUSER_OFF = 0x4E4
KXUSER_ORIG = bytes.fromhex('0f853d010000')
KXUSER_PATCH = bytes.fromhex('e93e01000090')

KEXDLL_NEEDLE = 'api-ms-win-core-realtime'.encode('utf-16le')
KEXDLL_REPLACEMENT = 'api-ms-win-core-xealtime'.encode('utf-16le')


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def patch_at(path, offset, old, new, label):
    p = Path(path)
    data = bytearray(p.read_bytes())
    cur = bytes(data[offset:offset + len(new)])
    if cur == new:
        print(f'{label}: already patched')
        return False
    if cur != old[:len(new)] and not cur.startswith(old):
        raise ValueError(f'{label}: unexpected bytes at {offset:x}: {cur.hex()}')
    data[offset:offset + len(new)] = new
    p.write_bytes(data)
    print(f'{label}: patched')
    return True


def patch_chrome_dll(path):
    patch_at(path, CHROME_CALLSITE_OFF, CHROME_CALLSITE_ORIG, CHROME_CALLSITE_PATCH, 'chrome.dll winstation jump')
    p = Path(path)
    data = bytearray(p.read_bytes())
    cur = bytes(data[CHROME_CAVE_OFF:CHROME_CAVE_OFF + len(CHROME_CAVE_CODE)])
    if cur != CHROME_CAVE_CODE:
        if set(cur) != {0xCC}:
            raise ValueError('chrome.dll code cave is neither int3 padding nor already patched')
        data[CHROME_CAVE_OFF:CHROME_CAVE_OFF + len(CHROME_CAVE_CODE)] = CHROME_CAVE_CODE
        p.write_bytes(data)
        print('chrome.dll winstation code cave: patched')
    else:
        print('chrome.dll winstation code cave: already patched')
    print('chrome.dll sha256=' + sha256(path))


def patch_kxbase(path):
    patch_at(path, KXBASE_OFF, KXBASE_ORIG, KXBASE_PATCH, 'KxBase.dll UpdateProcThreadAttribute')
    print('KxBase.dll sha256=' + sha256(path))


def patch_kxuser(path):
    patch_at(path, KXUSER_OFF, KXUSER_ORIG, KXUSER_PATCH, 'kxuser.dll Chromium no-sandbox injection')
    print('kxuser.dll sha256=' + sha256(path))


def patch_kexdll(path):
    p = Path(path)
    data = bytearray(p.read_bytes())
    count = data.count(KEXDLL_NEEDLE)
    if count == 1:
        p.write_bytes(data.replace(KEXDLL_NEEDLE, KEXDLL_REPLACEMENT))
        print('KexDll.dll realtime redirect: patched')
    elif KEXDLL_REPLACEMENT in data:
        print('KexDll.dll realtime redirect: already patched')
    else:
        raise ValueError(f'KexDll.dll realtime redirect marker count {count}')
    print('KexDll.dll sha256=' + sha256(path))


def main(argv):
    if len(argv) < 2:
        print('usage: patch-binary-compat.py chrome PATH | kxbase PATH | kxuser PATH | kexdll PATH')
        return 2
    what, path = argv[1], argv[2]
    {'chrome': patch_chrome_dll, 'kxbase': patch_kxbase, 'kxuser': patch_kxuser, 'kexdll': patch_kexdll}[what](path)
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
