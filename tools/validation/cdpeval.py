import paramiko, json, socket, base64, os, struct

# minimal websocket client over paramiko direct-tcpip channel
c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect('127.0.0.1', 11022, 'IEUser', password='Passw0rd!', timeout=15)

def chan():
    return c.get_transport().open_channel('direct-tcpip', ('127.0.0.1', 9222), ('127.0.0.1', 5555))

def fetch(path):
    ch = chan()
    ch.settimeout(25)
    ch.send(('GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' % path).encode())
    data = b''
    while True:
        try:
            b_ = ch.recv(4096)
        except socket.timeout:
            break
        if not b_:
            break
        data += b_
    ch.close()
    return data.split(b'\r\n\r\n', 1)[-1]

targets = json.loads(fetch('/json'))
page = next(t for t in targets if t.get('type') == 'page')
wsurl = page['webSocketDebuggerUrl']
print('ws url:', wsurl)
path = '/' + wsurl.split('/', 3)[3] if wsurl.count('/') >= 3 else wsurl

ch = chan()
ch.settimeout(30)
key = base64.b64encode(os.urandom(16)).decode()
hs = ('GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
      'Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n' % (path, key))
ch.send(hs.encode())
resp = b''
while b'\r\n\r\n' not in resp:
    resp += ch.recv(2048)
print('ws handshake:', resp.split(b'\r\n')[0])
rest = resp.split(b'\r\n\r\n', 1)[1]

def ws_send(payload):
    data = payload.encode()
    hdr = b'\x81'
    n = len(data)
    mask = os.urandom(4)
    if n < 126:
        hdr += bytes([0x80 | n])
    elif n < 65536:
        hdr += bytes([0x80 | 126]) + struct.pack('>H', n)
    else:
        hdr += bytes([0x80 | 127]) + struct.pack('>Q', n)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    ch.send(hdr + mask + masked)

def ws_recv():
    buf = rest
    while True:
        while len(buf) < 2:
            buf += ch.recv(4096)
        ln = buf[1] & 0x7f
        off = 2
        if ln == 126:
            while len(buf) < 4:
                buf += ch.recv(4096)
            ln = struct.unpack('>H', buf[2:4])[0]
            off = 4
        elif ln == 127:
            while len(buf) < 10:
                buf += ch.recv(4096)
            ln = struct.unpack('>Q', buf[2:10])[0]
            off = 10
        while len(buf) < off + ln:
            buf += ch.recv(4096)
        payload = buf[off:off+ln]
        buf = buf[off+ln:]
        return payload

mid = 0
def cmd(method, params=None):
    global mid
    mid += 1
    ws_send(json.dumps({'id': mid, 'method': method, 'params': params or {}}))
    while True:
        m = json.loads(ws_recv())
        if m.get('id') == mid:
            return m

r = cmd('Runtime.evaluate', {'expression': 'document.title+"|"+document.readyState+"|"+document.body.innerHTML.length+"|"+navigator.userAgent'})
print('eval:', json.dumps(r.get('result', {}).get('result', {}).get('value'))[:220])
r2 = cmd('Runtime.evaluate', {'expression': 'document.querySelector("h1")?document.querySelector("h1").textContent:"no-h1"'})
rn = cmd('Page.enable')
rn2 = cmd('Page.navigate', {'url': 'https://example.com/'})
print('navigate:', json.dumps(rn2.get('result',{}))[:300])
import time as _t; _t.sleep(6)
r3 = cmd('Runtime.evaluate', {'expression': 'document.title+"|"+(document.body?document.body.innerText.slice(0,300):"nobody")'})
print('after-nav:', r3.get('result',{}).get('result',{}).get('result',{}).get('value'))
print('h1:', json.dumps(r2.get('result', {}).get('result', {}).get('value')))
