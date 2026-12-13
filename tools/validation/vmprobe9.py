"""relaunch chrome with netlog at google.com and capture."""
import paramiko, time

c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect('127.0.0.1', 11022, 'IEUser', password='Passw0rd!', timeout=15)
si, so, se = c.exec_command('taskkill /f /im chrome.exe 2>nul', timeout=15)
try:
    (so.read() + se.read())
except Exception:
    pass
time.sleep(3)
sf = c.open_sftp()
bat = ('@echo off\r\n"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --disable-gpu-sandbox '
       '--user-data-dir=C:\\Users\\IEUser\\AppData\\Local\\cw7probe --no-first-run --remote-debugging-port=9222 '
       '--enable-features=NetworkServiceInProcess2 '
       '--log-net-log=C:/Users/IEUser/netlog2.json --net-log-capture-mode=Everything '
       '--enable-logging=stderr "https://www.google.com/" 1> C:\\Users\\IEUser\\chrome-out3.log 2>&1\r\n')
f = sf.file('C:/Users/IEUser/launch8.bat', 'w')
f.write(bat)
f.close()
c.exec_command('wmic process call create "cmd.exe /c C:\\\\Users\\\\IEUser\\\\launch8.bat"', timeout=20)
print('launched, waiting 40s')
time.sleep(40)
try:
    data = sf.file('C:/Users/IEUser/netlog2.json', 'r').read().decode(errors='replace')
    open('tmp/netlog2-local.json', 'w').write(data)
    print('netlog2 size', len(data))
except Exception as e:
    print('no netlog2:', e)
