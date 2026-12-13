import hashlib
import pathlib
import pefile
import struct

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / 'vxkex-next-extracted' / 'Kex64' / 'KxCryp.dll'
OUT = ROOT / 'dist' / 'pkg-stage-x64' / 'VxKexPatches' / 'Kex64' / 'KxCryp.dll'

# KxCryp redirects ncrypt.dll imports on Windows 7.  Chrome 159 imports
# NCryptCreateClaim even though the installer/browser paths relevant here do
# not call it, so process creation fails before user code runs unless the
# export exists.  Reuse the MakeSignature export slot (unused by Chrome and at
# the correct alphabetical position) and point it at the same harmless legacy
# forwarder target.  The string goes into alignment padding in .rdata.
CAVE_RVA = 0x37D8
CAVE_FILE_OFFSET = 0x1DD8
NEW_EXPORT = b'NCryptCreateClaim\0'


def main():
    data = bytearray(SRC.read_bytes())
    if len(data) != 27136:
        raise RuntimeError(f'unexpected KxCryp.dll length {len(data)}')
    if data[CAVE_FILE_OFFSET:CAVE_FILE_OFFSET+len(NEW_EXPORT)].strip(b'\0'):
        raise RuntimeError('export string cave is not zeroed')

    pe = pefile.PE(str(SRC))
    exp = pe.DIRECTORY_ENTRY_EXPORT
    names = [x.name.decode('ascii') for x in exp.symbols if x.name]
    idx = names.index('MakeSignature')
    if names[idx+1] != 'NCryptCreatePersistedKey':
        raise RuntimeError('unexpected KxCryp export ordering')

    data[CAVE_FILE_OFFSET:CAVE_FILE_OFFSET+len(NEW_EXPORT)] = NEW_EXPORT
    name_table_off = pe.get_offset_from_rva(exp.struct.AddressOfNames)
    struct.pack_into('<I', data, name_table_off + idx * 4, CAVE_RVA)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(data)
    check = pefile.PE(str(OUT))
    check_names = [x.name.decode('ascii') for x in check.DIRECTORY_ENTRY_EXPORT.symbols if x.name]
    if 'NCryptCreateClaim' not in check_names or 'NCryptCreatePersistedKey' not in check_names:
        raise RuntimeError('patched export validation failed')
    print(f'wrote {OUT}')
    print(hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main()
