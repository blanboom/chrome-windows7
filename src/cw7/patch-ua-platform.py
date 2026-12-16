"""Patch chrome.dll's User-Agent Client Hints GetPlatformVersion() so Win7/8/8.1
fall back to reporting platform version "10.0.0" instead of hitting NOTREACHED.

Chrome 159's version-enum switch only accepts enum >= 7 (Win10); smaller enums
(Win7=4) wrap past the unsigned compare and jump into int3/ud2. The injected
--user-agent in w7k32 used to bypass this whole code path; this patch fixes the
root cause so the injection is no longer needed.

159.0.8154.108 site (file offset 0x1ae2678, 18 bytes):
    mov rdx, rax          ; version enum returned in eax
    add eax, -7
    cmp eax, 6
    jae  +0x1aa           ; -> NOTREACHED for enum < 7
    add edx, -6           ; table index
Replacement clamps enum to a minimum of 7 before the same indexing, preserving
Win10+ behavior exactly:
    mov rdx, rax
    cmp edx, 7
    jae  +3               ; enum already >= 7: skip clamp
    push 7
    pop rdx
    add edx, -6
    nop x4
"""
import sys

SITE = 0x1AE2678  # file offset in 159.0.8154.108 chrome.dll
ORIG = bytes.fromhex("4889c283c0f983f8060f83aa01000083c2fa")
NEW = bytes.fromhex("4889c2"      # mov rdx, rax
                    "83fa07"      # cmp edx, 7
                    "7303"        # jae +3 (skip clamp)
                    "6a07"        # push 7
                    "5a"          # pop rdx
                    "83c2fa"      # add edx, -6
                    + "90" * 4)
assert len(ORIG) == len(NEW) == 18

def patch_ua_platform(path):
    with open(path, "r+b") as file:
        data = bytearray(file.read())
    current = bytes(data[SITE:SITE + len(ORIG)])
    if current == NEW:
        print(f"{path}: ua platform already patched")
        return 0
    if current != ORIG:
        raise ValueError(
            f"Unexpected chrome.dll code at {SITE:#x}: {current.hex()} "
            "(version-specific patch)")
    data[SITE:SITE + len(NEW)] = NEW
    with open(path, "wb") as file:
        file.write(data)
    print(f"{path}: ua platform fallback patched at {SITE:#x}")
    return 1

if __name__ == "__main__":
    sys.exit(0 if patch_ua_platform(sys.argv[1]) else 1)
