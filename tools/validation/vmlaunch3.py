"""launch chrome interactive via scheduled task XML import."""
import paramiko, time, sys

c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect('127.0.0.1', 11022, 'IEUser', password='Passw0rd!', timeout=15)

url = sys.argv[1] if len(sys.argv) > 1 else 'https://example.com/'
extra = sys.argv[2] if len(sys.argv) > 2 else ''

si, so, se = c.exec_command('taskkill /f /im chrome.exe 2>nul', timeout=15)
try:
    (so.read() + se.read())
except Exception:
    pass
time.sleep(3)

args = ('--user-data-dir=C:\\Users\\IEUser\\AppData\\Local\\cw7probe --no-first-run '
        '--remote-debugging-port=9222 --enable-features=NetworkServiceInProcess2 '
        + extra + ' ' + url)
xml = ('<?xml version="1.0" encoding="UTF-16"?>\r\n'
       '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\r\n'
       ' <Triggers><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers>\r\n'
       ' <Principals><Principal id="Author"><UserId>IEUser</UserId><LogonType>InteractiveToken</LogonType></Principal></Principals>\r\n'
       ' <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>'
       '<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>'
       '<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>'
       '<AllowHardTerminate>false</AllowHardTerminate>'
       '<ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>\r\n'
       ' <Actions Context="Author"><Exec>'
       '<Command>"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"</Command>'
       '<Arguments>' + args + '</Arguments>'
       '</Exec></Actions>\r\n'
       '</Task>\r\n')
sf = c.open_sftp()
f = sf.file('C:/Users/IEUser/cw7task.xml', 'w')
f.write(xml.encode('utf-16').decode('utf-16', errors='replace') if False else xml)
f.close()
# need utf-16 for schtasks xml - rewrite properly
data = xml.encode('utf-16')
f = sf.file('C:/Users/IEUser/cw7task.xml', 'wb')
f.write(data)
f.close()
c.exec_command('schtasks /delete /tn cw7c2 /f 2>nul', timeout=15)
si, so, se = c.exec_command('schtasks /create /tn cw7c2 /xml C:\\Users\\IEUser\\cw7task.xml /f', timeout=20)
print('create:', (so.read() + se.read()).decode(errors='replace')[:200])
si, so, se = c.exec_command('schtasks /run /tn cw7c2', timeout=20)
print('run:', (so.read() + se.read()).decode(errors='replace')[:120])
time.sleep(18)
si, so, se = c.exec_command('tasklist /fi "imagename eq chrome.exe" /fo csv 2>nul', timeout=20)
tl = (so.read() + se.read()).decode(errors='replace')
print('chrome procs:', len([l for l in tl.splitlines() if 'chrome.exe' in l.lower()]))
