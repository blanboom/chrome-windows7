"""Prepare the optional gpu-mesh Windows x64 test driver for a Win7 guest."""

import argparse
import json
from pathlib import Path, PureWindowsPath
import shutil

import pefile


def stage(driver, output, guest_dir):
    if not guest_dir.is_absolute():
        raise ValueError("Expected an absolute guest directory")
    output.mkdir(parents=True, exist_ok=True)
    destination = output / "vkremote_icd.dll"
    if driver.resolve() == destination.resolve():
        raise ValueError("Choose a staging directory separate from the Rust build")
    with pefile.PE(str(driver), fast_load=True) as pe:
        if pe.FILE_HEADER.Machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]:
            raise ValueError("Expected Windows x64 vkremote_icd.dll")
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        for module in pe.DIRECTORY_ENTRY_IMPORT:
            if module.dll.lower() == b"kernel32.dll":
                for entry in module.imports:
                    if entry.name == b"GetSystemTimePreciseAsFileTime":
                        pe.set_bytes_at_offset(entry.name_offset, b"GetSystemTimeAsFileTime\0")
        pe.write(str(destination))

    proxies = Path(__file__).resolve().parents[2] / "artifacts/proxies"
    for name in ("api-ms-win-core-synch-l1-2-0.dll", "bcryptprimitives.dll"):
        shutil.copyfile(proxies / name, output / name)
    # patch_win7_icd.py redirects bcryptprimitives.dll imports to w7bcryptprimitiv.dll;
    # the same shim binary must therefore also be staged under that name.
    shutil.copyfile(proxies / "bcryptprimitives.dll", output / "w7bcryptprimitiv.dll")
    manifest = {
        "file_format_version": "1.0.0",
        "ICD": {"library_path": (guest_dir / destination.name).as_posix(), "api_version": "1.3.0"},
    }
    (output / "vk.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--guest-dir", type=PureWindowsPath, default="C:/vk")
    args = parser.parse_args()
    stage(args.driver, args.output, args.guest_dir)
