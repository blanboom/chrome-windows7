"""Recompute OptionalHeader.CheckSum for a PE file in place."""
import sys
import pefile


def fix(path):
    pe = pefile.PE(path)
    want = pe.generate_checksum()
    if pe.OPTIONAL_HEADER.CheckSum != want:
        pe.OPTIONAL_HEADER.CheckSum = want
        pe.write(path)
        print(path, ": checksum -> 0x%08x" % want)
    pe.close()


if __name__ == "__main__":
    for p in sys.argv[1:]:
        fix(p)
