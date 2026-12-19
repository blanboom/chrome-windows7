"""DEPRECATED: superseded by the accelerator replacement in installer/build.py.

The build now swaps the bundled DLL for the upstream LiteRT prebuilt, which
both fixes the low-rank constant tensor bug (ml-drift feaf2340) and removes
the hardcoded D3D12 backend this script patched around. Kept for reference
only; nothing in the pipeline invokes it.

Patch libLiteRtWebGpuAccelerator.dll: force WebGPU backend D3D12 -> Vulkan.

On Windows, ml-drift's CreateWebGpuEnvironment hardcodes
wgpu::BackendType::D3D12 for the ExecutionEnvironment it creates for the
LiteRT WebGPU delegate. D3D12 does not exist on Win7, so every
deviceType:'gpu' WebNN compile fails with an empty LiteRT error
(compiled_model.cc:1215 -> accelerator->CreateDelegate).

This script locates Environment::InitializeInstanceAndAdapter via the
'vulkan_enable_f16_on_nvidia' toggle string's single code xref, then finds
the 'mov edx, [rcx+8]' load of preferred_backend_type_ that feeds both
options.backendType and the Vulkan-toggle compare, and rewrites it to
'push 6; pop rdx' (WGPUBackendType_Vulkan) - same 3-byte size.

Usage: python3 patch-litert-backend.py <dll> [-o out.dll]
Idempotent: reports already-patched files instead of failing.
"""
import struct
import sys

TOGGLE_STR = b'vulkan_enable_f16_on_nvidia\x00'
LOAD_PAT_REGS = (0x51, 0x50, 0x56, 0x57, 0x53, 0x59, 0x52, 0x55,
                 0x48, 0x49, 0x4e, 0x4f)
REPLACEMENT = bytes([0x6a, 0x06, 0x5a])  # push 6; pop rdx


def sections(data):
    pe = struct.unpack('<I', data[0x3c:0x40])[0]
    coff = pe + 4
    ns = struct.unpack('<H', data[coff + 2:coff + 4])[0]
    osz = struct.unpack('<H', data[coff + 16:coff + 18])[0]
    opt = coff + 20
    imgbase = struct.unpack('<Q', data[opt + 24:opt + 32])[0]
    sec = opt + osz
    out = []
    for i in range(ns):
        s = sec + i * 40
        name = data[s:s + 8].split(b'\x00')[0].decode()
        vsz, va, rsz, raw = struct.unpack('<IIII', data[s + 8:s + 24])
        out.append((name, va, vsz, raw))
    return imgbase, out


def patch(path, out_path=None):
    data = bytearray(open(path, 'rb').read())
    imgbase, secs = sections(data)

    def off2va(off):
        for name, va, vsz, raw in secs:
            if raw <= off < raw + vsz:
                return imgbase + va + (off - raw)
        return None

    soff = data.find(TOGGLE_STR)
    if soff < 0:
        print('FAIL: toggle string not found - unexpected build')
        return False
    sva = off2va(soff)

    # all rip-relative LEA xrefs to the toggle string
    xrefs = []
    for i in range(len(data) - 8):
        if data[i] in (0x48, 0x4c) and data[i + 1] == 0x8d and \
                (data[i + 2] & 0xc7) == 0x05:
            disp = struct.unpack('<i', data[i + 3:i + 7])[0]
            iva = off2va(i)
            if iva and iva + 7 + disp == sva:
                xrefs.append(i)
    if not xrefs:
        print('FAIL: no code xref to toggle string')
        return False

    patched = 0
    for fo in xrefs:
        window = data[max(0, fo - 200):fo + 60]
        j = window.find(b'\x83\xfa\x06')  # cmp edx, 6 (Vulkan)
        if j < 0:
            continue
        base = max(0, fo - 200)
        seg = data[base:base + j]
        # find the 8B r,08 load that produces edx within ~90 bytes before
        cands = []
        for k in range(max(0, len(seg) - 90), len(seg) - 3):
            if seg[k] == 0x8b and seg[k + 1] in LOAD_PAT_REGS and \
                    seg[k + 2] == 0x08:
                cands.append(k)
        if not cands:
            continue
        k = cands[-1]  # closest load before the compare
        abs_off = base + k
        if seg[k + 1] != 0x51:  # want specifically [rcx+8] -> edx
            print(f'skip: load uses reg {seg[k+1]:#x} not rdx at {hex(abs_off)}')
            continue
        if data[abs_off:abs_off + 3] == REPLACEMENT:
            print(f'already patched at {hex(abs_off)}')
            patched += 1
            continue
        data[abs_off:abs_off + 3] = REPLACEMENT
        print(f'patched: {hex(abs_off)}  8B5108 -> 6A065A')
        patched += 1

    if not patched:
        print('FAIL: no backend-type load site found')
        return False
    open(out_path or path, 'wb').write(bytes(data))
    print('written:', out_path or path)
    return True


if __name__ == '__main__':
    src = sys.argv[1]
    dst = None
    if len(sys.argv) > 3 and sys.argv[2] == '-o':
        dst = sys.argv[3]
    sys.exit(0 if patch(src, dst) else 1)
