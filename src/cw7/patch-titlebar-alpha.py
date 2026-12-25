"""Zero the 1px accent-border blend at the top of the restored-state titlebar.

chrome.dll 159.0.8154.113: BrowserFrameViewWin::PaintTitlebar mixes
kColorAccentBorder{Active,Inactive} (dark, semi-transparent because the OS
reads as Win10 19045) over y=0, painting a 1px dark line across the frame on
Win7 Aero. The instruction that shr ecx,0x18 extracts the alpha byte; and'ing
ecx with 0 keeps the same length with zero NOP padding.
"""
import sys

# file offset of `shr ecx, 0x18` (c1 e9 18) in chrome.dll 159.0.8154.113
OFFSET = 0x15ED840
ORIG = b"\xc1\xe9\x18"
REPL = b"\x83\xe1\x00"


def patch(path):
    data = bytearray(open(path, "rb").read())
    got = bytes(data[OFFSET:OFFSET + 3])
    if got == REPL:
        print(path, ": titlebar alpha already zeroed")
        return
    if got != ORIG:
        raise ValueError(f"{path}: unexpected bytes {got.hex()} at 0x{OFFSET:x}")
    data[OFFSET:OFFSET + 3] = REPL
    open(path, "wb").write(bytes(data))
    print(path, ": titlebar top-border alpha zeroed")


if __name__ == "__main__":
    for p in sys.argv[1:]:
        patch(p)
