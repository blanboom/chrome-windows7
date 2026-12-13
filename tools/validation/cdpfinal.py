"""final validation matrix with target-swap-aware reconnection."""
import paramiko, socket, json, base64, os, time, sys

c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect('127.0.0.1', 11022, 'IEUser', password='Passw0rd!', timeout=15)
t = c.get_transport()

def open_chan():
    ch = t.open_channel('direct-tcpip', ('127.0.0.1', 9222), ('127.0.0.1', 5555))
    ch.settimeout(20)
    return ch

def http_get(path):
    ch = open_chan()
    ch.send(('GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' % path).encode())
    data = b''
    try:
        while True:
            b = ch.recv(4096)
            if not b: break
            data += b
    except socket.timeout:
        pass
    ch.close()
    return data[data.find(b'\r\n\r\n')+4:]

def list_pages():
    try:
        return [x for x in json.loads(http_get('/json')) if x.get('type') == 'page']
    except Exception:
        return []

class WS:
    def __init__(self, wsurl):
        path = '/' + wsurl.split('/', 3)[3]
        self.ch = open_chan()
        key = base64.b64encode(os.urandom(16)).decode()
        hs = ('GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
              'Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n' % (path, key))
        self.ch.send(hs.encode())
        resp = b''
        while b'\r\n\r\n' not in resp:
            resp += self.ch.recv(4096)
        self.buf = bytearray(resp[resp.find(b'\r\n\r\n')+4:])
        self.mid = 0
    def send(self, payload):
        data = payload.encode()
        header = bytearray([0x81])
        L = len(data)
        if L < 126:
            header.append(0x80 | L)
        elif L < 65536:
            header.append(0x80 | 126); header += L.to_bytes(2, 'big')
        else:
            header.append(0x80 | 127); header += L.to_bytes(8, 'big')
        mask = os.urandom(4)
        header += mask
        self.ch.send(bytes(header) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
    def frame(self):
        buf = self.buf
        while len(buf) < 2:
            buf.extend(self.ch.recv(4096))
        b1, b2 = buf[0], buf[1]
        L = b2 & 0x7f
        idx = 2
        if L == 126:
            while len(buf) < 4: buf.extend(self.ch.recv(4096))
            L = int.from_bytes(buf[2:4], 'big'); idx = 4
        elif L == 127:
            while len(buf) < 10: buf.extend(self.ch.recv(4096))
            L = int.from_bytes(buf[2:10], 'big'); idx = 10
        while len(buf) < idx + L:
            buf.extend(self.ch.recv(4096))
        payload = bytes(buf[idx:idx+L])
        del buf[:idx+L]
        return payload
    def cmd(self, method, params=None, timeout=15):
        self.mid += 1
        i = self.mid
        self.send(json.dumps({'id': i, 'method': method, 'params': params or {}}))
        start = time.time()
        while time.time() - start < timeout:
            try:
                f = self.frame()
            except socket.timeout:
                continue
            except Exception:
                return {'error': 'conn-err'}
            if not f: continue
            try:
                m = json.loads(f)
            except Exception:
                continue
            if m.get('id') == i:
                return m
        return {'error': 'timeout'}
    def evaljs(self, expr, timeout=15):
        r = self.cmd('Runtime.evaluate', {'expression': expr, 'returnByValue': True}, timeout)
        try:
            return r['result']['result'].get('value')
        except Exception:
            return 'ERR:' + json.dumps(r)[:120]
    def close(self):
        try: self.ch.close()
        except Exception: pass

def connect_first_page():
    for attempt in range(4):
        pages = list_pages()
        if pages:
            try:
                return WS(pages[0]['webSocketDebuggerUrl']), pages[0]
            except Exception:
                time.sleep(2)
        time.sleep(2)
    return None, None

results = {}

# 1. current page (example.com from launch)
ws, page = connect_first_page()
if not ws:
    print('NO PAGE'); sys.exit(1)
results['example title'] = ws.evaljs('document.title')
results['example h1'] = ws.evaljs('document.querySelector("h1") ? document.querySelector("h1").textContent.trim() : "no-h1"')
results['cookie-write'] = ws.evaljs('document.cookie="cw7t=1;path=/"; document.cookie.includes("cw7t=1")')
results['localstorage'] = ws.evaljs('localStorage.setItem("x","1"); localStorage.getItem("x")')
results['js-es2023'] = ws.evaljs('[1,2,3].findLast(x=>x>1) + (typeof structuredClone)')

# 2. navigate google, reconnect to new target
ws.cmd('Page.enable')
ws.cmd('Page.navigate', {'url': 'https://www.google.com/'})
ws.close()
time.sleep(8)
ws, page = connect_first_page()
results['google url'] = ws.evaljs('location.href.slice(0,40)') if ws else 'no-target'
results['google title'] = ws.evaljs('document.title') if ws else 'no-target'
results['google bodylen'] = ws.evaljs('document.body ? document.body.innerHTML.length : -1') if ws else 'no-target'
results['google readyState'] = ws.evaljs('document.readyState') if ws else 'no-target'

# 3. accounts.google.com login page
if ws:
    ws.cmd('Page.navigate', {'url': 'https://accounts.google.com/signin'})
    ws.close()
time.sleep(9)
ws, page = connect_first_page()
results['accounts url'] = ws.evaljs('location.href.slice(0,60)') if ws else 'no-target'
results['accounts title'] = ws.evaljs('document.title') if ws else 'no-target'
results['accounts has-input'] = ws.evaljs('!!document.querySelector("input")') if ws else 'no-target'
results['accounts bodylen'] = ws.evaljs('document.body ? document.body.innerHTML.length : -1') if ws else 'no-target'

# 4. back to example for webgl + fetch (isolated last)
if ws:
    ws.cmd('Page.navigate', {'url': 'https://example.com/'})
    ws.close()
time.sleep(6)
ws, page = connect_first_page()
if ws:
    r = ws.cmd('Runtime.evaluate', {'expression': 'fetch("https://example.com/").then(r=>r.status).catch(e=>"err:"+e.message)', 'awaitPromise': True, 'returnByValue': True}, 20)
    try:
        results['fetch example status'] = r['result']['result'].get('value')
    except Exception:
        results['fetch example status'] = 'ERR:' + json.dumps(r)[:100]
    results['webgl'] = ws.evaljs('''(function(){
      try {
        var cv = document.createElement('canvas');
        var gl = cv.getContext('webgl2') || cv.getContext('webgl');
        if (!gl) return 'no-webgl-context';
        return gl.getParameter(gl.VERSION) + ' | ' + gl.getParameter(gl.RENDERER);
      } catch(e) { return 'err:' + e.message; }
    })()''', 20)
    ws.close()

print('\n=== FINAL MATRIX ===')
for k, v in results.items():
    print('%s: %s' % (k, str(v)[:130]))
