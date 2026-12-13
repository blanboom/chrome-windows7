import ctypes
import ctypes.wintypes as wt
import pathlib
import shutil
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_MSI = ROOT / 'downloads' / 'googlechromestandaloneenterprise64.msi'
OUT_MSI = ROOT / 'dist' / 'pkg-stage-x64' / 'googlechromestandaloneenterprise64.msi'
OUT_BOOTSTRAP = ROOT / 'dist' / 'pkg-stage-x64' / 'GoogleChromeInstaller.exe'
OUT_OFFLINE_INSTALLER = ROOT / 'dist' / 'pkg-stage-x64' / 'ChromeOfflineInstaller.exe'
WORK = ROOT / 'tmp' / 'patched-googlechromeinstaller-x64.bin'

# Stream positions in googlechromestandaloneenterprise64.msi version 159.0.8154.59.
# The outer and inner 7z archives use Copy compression, so these executable
# images are contiguous inside the containing archive and can be patched in place.
UPDATER7Z_IN_OUTER = 4648628
INNER_INSTALLER_IN_UPDATER7Z = 5514
INNER_INSTALLER_LEN = 162144168
UPDATER_EXE_IN_UPDATER7Z = 162150335
UPDATER7Z_LEN = 169842100
OUTER_LEN = 175186864


def patch_pe_version(buf: bytearray, off: int, label: str) -> None:
    if buf[off:off+2] != b'MZ':
        raise RuntimeError(f'{label}: missing MZ at {off:#x}')
    pe = struct.unpack_from('<I', buf, off + 0x3c)[0] + off
    if buf[pe:pe+4] != b'PE\0\0':
        raise RuntimeError(f'{label}: missing PE at {pe:#x}')
    opt = pe + 24
    for rel in (40, 48):
        struct.pack_into('<H', buf, opt + rel, 6)
        struct.pack_into('<H', buf, opt + rel + 2, 1)
    print(f'patched-pe {label}')


def read_binary_stream(msi_path: pathlib.Path, name: str) -> bytes:
    msi = ctypes.windll.msi
    h = wt.HANDLE()
    r = msi.MsiOpenDatabaseW(str(msi_path), 0, ctypes.byref(h))
    if r:
        raise RuntimeError(f'MsiOpenDatabaseW failed {r}')
    try:
        hv = wt.HANDLE()
        q = f"SELECT `Name`,`Data` FROM `Binary` WHERE `Name`='{name}'"
        if msi.MsiDatabaseOpenViewW(h, q, ctypes.byref(hv)):
            raise RuntimeError('MsiDatabaseOpenViewW failed')
        if msi.MsiViewExecute(hv, None):
            raise RuntimeError('MsiViewExecute failed')
        hr = wt.HANDLE()
        if msi.MsiViewFetch(hv, ctypes.byref(hr)):
            raise RuntimeError('binary stream not found')
        try:
            data = b''
            chunk = ctypes.create_string_buffer(1024 * 1024)
            while True:
                n = wt.DWORD(len(chunk))
                rr = msi.MsiRecordReadStream(hr, 2, chunk, ctypes.byref(n))
                if rr or n.value == 0:
                    break
                data += chunk.raw[:n.value]
            return data
        finally:
            msi.MsiCloseHandle(hr)
            msi.MsiCloseHandle(hv)
    finally:
        msi.MsiCloseHandle(h)


def open_transaction(msi_path: pathlib.Path):
    msi = ctypes.windll.msi
    MSIDBOPEN_TRANSACT = 1
    h = wt.HANDLE()
    r = msi.MsiOpenDatabaseW(str(msi_path), MSIDBOPEN_TRANSACT, ctypes.byref(h))
    if r:
        raise RuntimeError(f'MsiOpenDatabaseW transaction failed {r}')
    return msi, h


def write_binary_stream_with_handle(msi, h, name: str, data_path: pathlib.Path) -> None:
    MSIMODIFY_UPDATE = 3
    hv = wt.HANDLE()
    q = f"SELECT `Name`,`Data` FROM `Binary` WHERE `Name`='{name}'"
    r = msi.MsiDatabaseOpenViewW(h, q, ctypes.byref(hv))
    if r:
        raise RuntimeError(f'MsiDatabaseOpenViewW failed {r}')
    if msi.MsiViewExecute(hv, None):
        raise RuntimeError('MsiViewExecute failed')
    hr = wt.HANDLE()
    if msi.MsiViewFetch(hv, ctypes.byref(hr)):
        raise RuntimeError('binary stream not found for update')
    r = msi.MsiRecordSetStreamW(hr, 2, str(data_path))
    if r:
        raise RuntimeError(f'MsiRecordSetStreamW failed {r}')
    r = msi.MsiViewModify(hv, MSIMODIFY_UPDATE, hr)
    if r:
        raise RuntimeError(f'MsiViewModify update failed {r}')
    msi.MsiCloseHandle(hr)
    msi.MsiCloseHandle(hv)


def retarget_doinstall_with_handle(msi, h) -> None:
    # 3106 = custom action type 34 (exe with command line) + deferred in-script
    # + no-impersonate.  This preserves the original MSI's system-context
    # execution semantics while making the executable path stable enough for
    # an IFEO/VxKex rule.  The unmodified Binary stream remains embedded.
    MSIMODIFY_UPDATE = 3
    hv = wt.HANDLE()
    q = "SELECT * FROM `CustomAction` WHERE `Action`='DoInstall'"
    r = msi.MsiDatabaseOpenViewW(h, q, ctypes.byref(hv))
    if r:
        raise RuntimeError(f'MsiDatabaseOpenViewW CustomAction failed {r}')
    if msi.MsiViewExecute(hv, None):
        raise RuntimeError('MsiViewExecute CustomAction failed')
    hr = wt.HANDLE()
    if msi.MsiViewFetch(hv, ctypes.byref(hr)):
        raise RuntimeError('DoInstall row not found')
    msi.MsiRecordSetInteger(hr, 2, 3106)
    msi.MsiRecordSetStringW(hr, 3, 'TARGETDIR')
    # InstallCommand is for Google's updater meta-installer, not for the nested
    # Chrome mini-installer.  Passing it through makes setup.exe wait forever;
    # invoke the official mini-installer with its own system/silent arguments.
    target = '"C:\\ChromeWin7Bootstrap\\ChromeOfflineInstaller.exe" --system-level --silent'
    msi.MsiRecordSetStringW(hr, 4, target)
    r = msi.MsiViewModify(hv, MSIMODIFY_UPDATE, hr)
    if r:
        raise RuntimeError(f'MsiViewModify DoInstall failed {r}')
    msi.MsiCloseHandle(hr)
    msi.MsiCloseHandle(hv)


def write_patched_msi(msi_path: pathlib.Path, data_path: pathlib.Path) -> None:
    # The retargeted DoInstall action runs the stable extracted bootstrap copy.
    # Replace the now-unused embedded copy with zeros of the same length.  MSI
    # structured storage does not shrink, but the zeroed sectors compress to
    # almost nothing inside the final single-file installer.
    zeros = data_path.with_name('googlechromeinstaller-zero-padding.bin')
    if not zeros.exists() or zeros.stat().st_size != OUTER_LEN:
        with open(zeros, 'wb') as f:
            f.truncate(OUTER_LEN)
    MSIMODIFY_UPDATE = 3
    msi, h = open_transaction(msi_path)
    try:
        write_binary_stream_with_handle(msi, h, 'GoogleChromeInstaller', zeros)
        retarget_doinstall_with_handle(msi, h)
        for action in ('ExtractTagInfoFromInstaller', 'ShowInstallerResultUIString'):
            hv = wt.HANDLE()
            q = f"SELECT `Action`,`Condition`,`Sequence` FROM `InstallExecuteSequence` WHERE `Action`='{action}'"
            r = msi.MsiDatabaseOpenViewW(h, q, ctypes.byref(hv))
            if r:
                raise RuntimeError(f'MsiDatabaseOpenViewW sequence failed {r}')
            if msi.MsiViewExecute(hv, None):
                raise RuntimeError('MsiViewExecute sequence failed')
            hr = wt.HANDLE()
            if msi.MsiViewFetch(hv, ctypes.byref(hr)):
                raise RuntimeError(f'{action} row not found')
            msi.MsiRecordSetStringW(hr, 2, '1=2')
            r = msi.MsiViewModify(hv, MSIMODIFY_UPDATE, hr)
            if r:
                raise RuntimeError(f'MsiViewModify sequence update failed {r}')
            msi.MsiCloseHandle(hr)
            msi.MsiCloseHandle(hv)
        r = msi.MsiDatabaseCommit(h)
        if r:
            raise RuntimeError(f'MsiDatabaseCommit failed {r}')
    finally:
        msi.MsiCloseHandle(h)


def main() -> None:
    OUT_MSI.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(SRC_MSI, OUT_MSI)
    outer = bytearray(read_binary_stream(SRC_MSI, 'GoogleChromeInstaller'))
    if len(outer) != OUTER_LEN:
        raise RuntimeError(f'unexpected outer installer length {len(outer)}')
    patch_pe_version(outer, 0, 'GoogleChromeInstaller bootstrap')

    uoff = UPDATER7Z_IN_OUTER
    if outer[uoff:uoff+6] != b'7z\xbc\xaf\x27\x1c':
        raise RuntimeError('updater.7z signature mismatch in outer archive')
    # Keep updater.7z bit-for-bit intact in the outer updater bootstrap because
    # its CRCs cover the embedded files.  Extract the nested official Chrome
    # offline installer separately and use that as the MSI custom-action target;
    # this avoids the updater meta-installer's Win10-only unpacking path while
    # retaining Google's official Chrome install payload and setup.exe flow.
    inner_off = uoff + INNER_INSTALLER_IN_UPDATER7Z
    inner = bytearray(outer[inner_off:inner_off+INNER_INSTALLER_LEN])
    patch_pe_version(inner, 0, 'embedded 159.0.8154.59_chrome_installer.exe')

    WORK.parent.mkdir(parents=True, exist_ok=True)
    WORK.write_bytes(outer)
    OUT_BOOTSTRAP.write_bytes(outer)
    OUT_OFFLINE_INSTALLER.write_bytes(inner)
    write_patched_msi(OUT_MSI, WORK)
    print(f'wrote {OUT_MSI}')
    print(f'wrote {OUT_BOOTSTRAP}')
    print(f'wrote {OUT_OFFLINE_INSTALLER}')


if __name__ == '__main__':
    main()
