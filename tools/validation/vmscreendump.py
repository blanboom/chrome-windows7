"""capture guest screen via qemu monitor screendump, convert to png."""
import socket, time, os, sys, zlib, struct

s = socket.create_connection(('127.0.0.1', 4445), timeout=10)
time.sleep(0.5)
try:
    s.recv(4096)
except Exception:
    pass
out = sys.argv[1] if len(sys.argv) > 1 else 'tmp/vmscreen.ppm'
s.sendall(('screendump C:/Users/Administrator/repos/chrome-win7-runtime/' + out.replace('/', '-') + '\r\n').encode())
time.sleep(2)
s.close()
ppm = 'C:/Users/Administrator/repos/chrome-win7-runtime/' + out.replace('/', '-')
data = open(ppm, 'rb').read()
# parse ppm header: P6\n<w> <h>\n255\n
parts = data.split(b'\n', 3)
w, h = [int(x) for x in parts[1].split()]
px = data[len(parts[0]) + len(parts[1]) + len(parts[2]) + 3:]
raw = b''
for y in range(h):
    raw += b'\x00' + px[y * w * 3:(y + 1) * w * 3]
comp = zlib.compress(raw, 6)
def chunk(typ, d):
    c = typ + d
    return struct.pack('>I', len(d)) + c + struct.pack('>I', zlib.crc32(c))
png = b'\x89PNG\r\n\x1a\n'
png += chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0))
png += chunk(b'IDAT', comp)
png += chunk(b'IEND', b'')
pngname = sys.argv[2] if len(sys.argv) > 2 else 'tmp/vmscreen.png'
open(pngname, 'wb').write(png)
print('png written', pngname, len(png))
