"""Patch chrome.dll's User-Agent Client Hints GetPlatformVersion() so Win7/8/8.1
fall back to reporting platform version "10.0.0" instead of hitting NOTREACHED.

Chrome's version-enum switch only accepts enum >= 7 (Win10); smaller enums
(Win7=4) wrap past the unsigned compare and jump into int3/ud2. This patch
clamps the enum to a minimum of 7 before the same indexing, preserving Win10+
behavior exactly.

Version-resilient scan: the 14-byte site shape is stable across 159/160
(only the jae displacement differs, and it is not part of the patched bytes):
    mov rdx, rax ; add eax,-7 ; cmp eax,6 ; jae +X ; add edx,-6
Replacement (exactly 14 bytes) clamps edx to >= 7 then falls into the same
add edx,-6 table indexing.
"""
import sys

ORIG = bytes.fromhex("4889c283c0f983f806735283c2fa")
# 159's near-jump flavor: same semantics, 18-byte site
ORIG159 = bytes.fromhex("4889c283c0f983f8060f83aa01000083c2fa")

NEW = bytes.fromhex("4889c2"      # mov rdx, rax
                    "83fa07"      # cmp edx, 7
                    "7303"        # jae +3 (skip clamp)
                    "6a07"        # push 7
                    "5a"          # pop rdx
                    "83c2fa")     # add edx, -6
NEW159 = bytes.fromhex("4889c2" "83fa07" "7303" "6a07" "5a" "83c2fa" + "90" * 4)

def patch_ua_platform(path):
    data = bytearray(open(path, 'rb').read())
    count = 0
    for orig, new in ((ORIG, NEW), (ORIG159, NEW159)):
        i = 0
        while True:
            j = bytes(data).find(orig, i)
            if j < 0:
                break
            data[j:j+len(orig)] = new
            count += 1
            print('%s: patched ua platform at file offset 0x%x' % (path, j))
            i = j + 1
    if count:
        open(path, 'wb').write(bytes(data))
    else:
        raise RuntimeError('%s: ua platform site not found' % path)

if __name__ == '__main__':
    patch_ua_platform(sys.argv[1])
    print('patched ua platform in', sys.argv[1])
