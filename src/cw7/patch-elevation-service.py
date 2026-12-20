"""Patch Google Chrome's elevation_service.exe for Windows 7.

Google Chrome's branded elevation service wraps App-Bound plaintext with an
NCrypt-persisted AES key in PreProcessData/PostProcessData. The Microsoft
Software Key Storage Provider only supports persisted AES keys from Windows 8;
on Windows 7 NCryptCreatePersistedKey("AES") fails with NTE_NOT_SUPPORTED and
every EncryptData call returns 0x80090029, so Chrome silently falls back to
legacy DPAPI v10 cookies.

The internal layer does not exist in unbranded Chromium at all: upstream
App-Bound protection is caller-context DPAPI plus SYSTEM-context DPAPI with
executable path validation. Replacing both preprocessing entry points with a
move-only pass-through restores exactly that upstream behavior, including
PROTECTION_PATH_VALIDATION_WITH_ISOLATION.

Both functions share the same signature:

    base::expected<std::string, HRESULT> ProcessData(std::string& input,
                                                     InternalFlags* flags)

They are called with the expected out-pointer in rcx, the input string in rdx
and the flags byte in r8. The expected layout is {byte discriminant at +0,
std::string payload at +8} where 0 means value and 1 means error. The input is
moved into the payload: callers swap the payload back into their own string,
so the input representation is zeroed to transfer ownership exactly once.
"""

# clang/libc++ x64. std::string is 24 bytes: {data ptr, size, capacity}.
STUB = bytes([
    0x0F, 0x10, 0x02,              # movups xmm0, [rdx]
    0x0F, 0x11, 0x41, 0x08,        # movups [rcx+8], xmm0
    0x48, 0x8B, 0x42, 0x10,        # mov rax, [rdx+16]
    0x48, 0x89, 0x41, 0x18,        # mov [rcx+24], rax
    0x0F, 0x57, 0xC0,              # xorps xmm0, xmm0
    0x0F, 0x11, 0x02,              # movups [rdx], xmm0
    0x48, 0xC7, 0x42, 0x10, 0, 0, 0, 0,  # mov qword [rdx+16], 0
    0xC6, 0x01, 0x00,              # mov byte [rcx], 0
    0x41, 0xC6, 0x00, 0x00,        # mov byte [r8], 0
    0x48, 0x8B, 0xC1,              # mov rax, rcx
    0xC3,                          # ret
])


# PostProcessData additionally guards the upgrade path: profiles written by
# the older CNG-key builds carry a 93-byte ciphertext blob (first byte 0x03 or
# 0x04) where the passthrough scheme expects the bare 32-bit-byte plaintext
# key. Passing that ciphertext through unchecked reaches
# chrome.dll's CHECK_EQ(key.size(), 32u) and crashes the browser at startup.
# libc++ std::string long layout keeps the size at +8; anything other than the
# 32-byte plaintext is rejected with HRESULT 0x8004a003 so Chrome degrades and
# rewrites the key instead of crashing.
POST_STUB = bytes.fromhex(
    "48837a0820"      # cmp qword [rdx+8], 0x20
    "7412"            # je passthrough
    "c60101"          # mov byte [rcx], 1
    "c7410803a00480"  # mov dword [rcx+8], 0x8004a003
    "41c60000"        # mov byte [r8], 0
    "488bc1"          # mov rax, rcx
    "c3"              # ret
) + STUB

# File offsets of PreProcessData and PostProcessData in the branded
# 159.0.8154.113 elevation_service.exe, with their original prologue bytes.
# (Re-derived per version by fingerprinting original function tails in the
# previously patched binary and cross-validating the prologue bytes.)
PATCHES = {
    0x57B80: bytes.fromhex("4157415641554154"),  # PreProcessData
    0x582C0: bytes.fromhex("4157415656575348"),  # PostProcessData
}


def patch(path):
    with open(path, "r+b") as file:
        data = bytearray(file.read())
    for offset, prologue in PATCHES.items():
        stub = POST_STUB if offset == 0x582C0 else STUB
        current = bytes(data[offset:offset + len(prologue)])
        if current == stub[:len(prologue)]:
            continue  # Already patched.
        if current != prologue:
            raise ValueError(
                f"Unexpected elevation_service.exe code at {offset:#x}: "
                f"{current.hex()} (version-specific patch)")
        data[offset:offset + len(stub)] = stub
        end = offset + len(stub)
        data[end:end + 16] = b"\xcc" * 16
    with open(path, "wb") as file:
        file.write(data)


if __name__ == "__main__":
    import sys
    patch(sys.argv[1])
