"""Patch WebGPU's mandatory ANGLE-D3D11 LUID query in chrome.dll.

webgpu_decoder_impl.cc CreatePreferredAdapter() hard-requires querying an
ID3D11Device LUID from ANGLE on Windows and returns nullptr otherwise, even
when the Dawn backend in use is Vulkan or standalone D3D11. On Win7 ANGLE runs
the Vulkan backend (or DXVK translates D3D11), so skip the LUID chaining block
entirely: adapters are then enumerated without a LUID filter, which is correct
for single-GPU Win7 machines.

  jne +0x1aa  ->  jmp +0x1ab ; nop   (unconditionally skip the LUID block)

Version-resilient scan: the instruction shape `test bpl,1 ; jne +0x1aa`
preceded by `mov rcx,r?? ; call` is unique in chrome.dll (validated on
159.0.8154.108/.113 — the call displacement in between is version-specific
and wildcarded).
"""
import sys, os, re

PATTERN = re.compile(re.escape(bytes.fromhex('4c89f1')) + b'.{5}' +
                     re.escape(bytes.fromhex('40f6c501')) +
                     b'(\x0f\x85\xaa\x01\x00\x00)', re.DOTALL)
REPLACE = bytes.fromhex('e9ab01000090')
EXPECT = bytes.fromhex('0f85aa010000')

def patch(data, name):
    if os.path.basename(name) != 'chrome.dll':
        return data
    data = bytearray(data)
    hits = list(PATTERN.finditer(bytes(data)))
    if len(hits) != 1:
        raise RuntimeError('%s: webgpu luid site count %d, expected 1' % (name, len(hits)))
    m = hits[0]
    off = m.start(1)
    cur = bytes(data[off:off+6])
    if cur == REPLACE:
        return bytes(data)
    if cur != EXPECT:
        raise RuntimeError('%s: bytes at 0x%x are %s, expected %s' % (name, off, cur.hex(), EXPECT.hex()))
    data[off:off+6] = REPLACE
    print('%s: patched webgpu luid gate at file offset 0x%x' % (name, off))
    return bytes(data)

if __name__ == '__main__':
    src, dst = sys.argv[1], sys.argv[2]
    patched = patch(open(src, 'rb').read(), src)
    open(dst, 'wb').write(patched)
    print('patched webgpu luid gate in', src)
