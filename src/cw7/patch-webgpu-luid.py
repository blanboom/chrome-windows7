"""Patch WebGPU's mandatory ANGLE-D3D11 LUID query in chrome.dll (159.0.8154.108).

webgpu_decoder_impl.cc CreatePreferredAdapter() hard-requires querying an
ID3D11Device LUID from ANGLE on Windows and returns nullptr otherwise, even
when the Dawn backend in use is Vulkan or standalone D3D11. On Win7 ANGLE runs
the Vulkan backend (or DXVK translates D3D11), so skip the LUID chaining block
entirely: adapters are then enumerated without a LUID filter, which is correct
for single-GPU Win7 machines.

  jne +0x1aa  ->  jmp +0x1ab ; nop   (unconditionally skip the LUID block)
"""
import sys, os

PATCH_OFFSET = 0xf0b4a3d
EXPECT = bytes.fromhex('0f85aa010000')
REPLACE = bytes.fromhex('e9ab01000090')

def patch(data, name):
    if os.path.basename(name) != 'chrome.dll':
        return data
    data = bytearray(data)
    cur = bytes(data[PATCH_OFFSET:PATCH_OFFSET + 6])
    if cur == REPLACE:
        return bytes(data)  # already patched
    if cur != EXPECT:
        raise RuntimeError('%s: bytes at 0x%x are %s, expected %s' % (
            name, PATCH_OFFSET, cur.hex(), EXPECT.hex()))
    data[PATCH_OFFSET:PATCH_OFFSET + 6] = REPLACE
    return bytes(data)

if __name__ == '__main__':
    src, dst = sys.argv[1], sys.argv[2]
    patched = patch(open(src, 'rb').read(), src)
    open(dst, 'wb').write(patched)
    print('patched webgpu luid gate in', src)
