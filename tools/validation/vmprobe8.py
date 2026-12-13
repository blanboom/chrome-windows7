import paramiko, time, json, urllib.request, sys
sys.stdout = open(r'C:\Users\Administrator\repos\chrome-win7-runtime\tmp\vmprobe6-out.txt', 'w', buffering=1, encoding='utf-8', errors='replace')
sys.stderr = sys.stdout

c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect('127.0.0.1', 11022, 'IEUser', password='Passw0rd!', timeout=15)
def run(cmd, t=30):
    si, so, se = c.exec_command(cmd, timeout=t)
    return (so.read() + se.read()).decode(errors='replace')

run('taskkill /f /im chrome.exe 2>nul', 15)
time.sleep(1.5)
sftp = c.open_sftp()
bat = ('@echo off\r\n"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --disable-gpu-sandbox '
       '--user-data-dir=C:\\Users\\IEUser\\AppData\\Local\\cw7probe --no-first-run --remote-debugging-port=9222 --enable-features=NetworkServiceInProcess2 --disable-features=AsyncDns '
       '--log-net-log=C:/Users/IEUser/netlog.json --net-log-capture-mode=Everything --enable-logging=stderr --v=0 "https://example.com" 1> C:\\Users\\IEUser\\chrome-out2.log 2>&1\r\n')
with sftp.open('C:/Users/IEUser/launch7.bat', 'w') as f:
    f.write(bat)
run('wmic process call create "cmd.exe /c C:\\\\Users\\\\IEUser\\\\launch7.bat" 2>nul', 20)
print('launched')
time.sleep(25)
try:
    targets = json.load(urllib.request.urlopen('http://127.0.0.1:19224/json', timeout=15))
    print('CDP UP:', [(t.get('type'), t.get('url', '')[:40]) for t in targets][:5])
except Exception as e:
    print('cdp fail', type(e).__name__)
tl = run('tasklist /fi "imagename eq chrome.exe" /fo csv 2>nul', 20)
print('chrome procs:', len([l for l in tl.splitlines() if 'chrome.exe' in l.lower()]))
log = run('type C:\\Users\\IEUser\\chrome-out2.log 2>nul', 25)
lines = log.splitlines()
print('log lines:', len(lines))
for l in lines[-35:]:
    print(l[:160])
print('done')
