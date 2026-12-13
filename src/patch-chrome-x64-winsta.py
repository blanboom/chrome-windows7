#!/usr/bin/env python3
import struct, hashlib, sys
from pathlib import Path
from keystone import Ks, KS_ARCH_X86, KS_MODE_64

# Chrome 159.0.8154.59 x64 official chrome.dll
CALLSITE_RVA = 0x2AC40F5
CALLSITE_ORIG = bytes.fromhex('31c931d241b808000080ff1573f5c00f')
RETURN_RVA = 0x2AC4105
CAVE_RVA = 0x10433A7E
CAVE_SIZE = 386
TEXT_FILE_TO_RVA = 0xA00
GET_CURRENT_PROCESS_ID_IAT_RVA = 0x1257B480
CREATE_WINDOW_STATION_W_IAT_RVA = 0x126D3678

def asm_at(code, addr):
    ks = Ks(KS_ARCH_X86, KS_MODE_64)
    data, _ = ks.asm(code, addr=addr)
    return bytes(data)

def call_iat(rva, iat_rva):
    return b'\xff\x15' + struct.pack('<i', iat_rva - (rva + 6))

def jmp_rel(rva, target_rva):
    return b'\xe9' + struct.pack('<i', target_rva - (rva + 5))

def build_cave():
    part1 = '''
sub rsp, 0x80
mov [rsp + 0x50], r9
mov dword ptr [rsp + 0x20], 0x00620073
mov dword ptr [rsp + 0x24], 0x0078006f
mov dword ptr [rsp + 0x28], 0x0077005f
mov dword ptr [rsp + 0x2c], 0x00740073
mov dword ptr [rsp + 0x30], 0x005f0061
mov word ptr [rsp + 0x44], 0
'''
    code = asm_at(part1, CAVE_RVA)
    pos = CAVE_RVA + len(code)
    code += call_iat(pos, GET_CURRENT_PROCESS_ID_IAT_RVA)
    pos += 6
    part2 = '''
mov edx, eax
mov ecx, 8
lea r10, [rsp + 0x42]
hex_loop:
mov eax, edx
and eax, 0xf
cmp eax, 0xa
jb hex_digit
add eax, 0x57
jmp hex_store
hex_digit:
add eax, 0x30
hex_store:
mov word ptr [r10], ax
sub r10, 2
shr edx, 4
dec ecx
jnz hex_loop
lea rcx, [rsp + 0x20]
xor edx, edx
mov r8d, 0x80000008
mov r9, [rsp + 0x50]
'''
    p2 = asm_at(part2, pos)
    code += p2
    pos += len(p2)
    code += call_iat(pos, CREATE_WINDOW_STATION_W_IAT_RVA)
    pos += 6
    part3 = '''
add rsp, 0x80
'''
    p3 = asm_at(part3, pos)
    code += p3
    pos += len(p3)
    code += jmp_rel(pos, RETURN_RVA)
    if len(code) > CAVE_SIZE:
        raise RuntimeError(f'cave too large: {len(code)}')
    return code

def patch(path):
    p = Path(path)
    data = bytearray(p.read_bytes())
    call_off = CALLSITE_RVA - TEXT_FILE_TO_RVA
    cave_off = CAVE_RVA - TEXT_FILE_TO_RVA
    old = bytes(data[call_off:call_off+len(CALLSITE_ORIG)])
    if old != CALLSITE_ORIG:
        raise RuntimeError(f'callsite mismatch at {call_off:x}: {old.hex()}')
    cave = build_cave()
    if bytes(data[cave_off:cave_off+len(cave)]) != b'\xcc' * len(cave):
        raise RuntimeError('cave is not empty padding')
    data[call_off:call_off+len(CALLSITE_ORIG)] = jmp_rel(CALLSITE_RVA, CAVE_RVA) + b'\x90' * (len(CALLSITE_ORIG)-5)
    data[cave_off:cave_off+len(cave)] = cave
    p.write_bytes(data)
    print(f'{p}: patched unique window station cave at rva {CAVE_RVA:x}, cave bytes {len(cave)}')
    print(f'{p}: sha256={hashlib.sha256(data).hexdigest()}')

if __name__ == '__main__':
    patch(sys.argv[1] if len(sys.argv) > 1 else r'C:\Users\Administrator\repos\chrome-win7-runtime\dist\ChromeWin7-x64\Chrome\159.0.8154.59\chrome.dll')
