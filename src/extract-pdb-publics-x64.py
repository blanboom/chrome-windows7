import subprocess,re,pickle,sys,os
root=r'C:\Users\Administrator\repos\chrome-win7-runtime'
pdb=root+r'\symbols\chrome-x64.dll.pdb'
tool=root+r'\llvm\bin\llvm-pdbutil.exe'
out=root+r'\symbols\chrome-x64-publics.pkl'
cmd=[tool,'dump','--publics',pdb]
proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8',errors='replace',bufsize=1024*1024)
syms=[]
pending=None
pat=re.compile(r'flags = ([^,]+), addr = ([0-9a-fA-F]+):([0-9]+)')
count=0
for line in proc.stdout:
    if 'S_PUB32' in line and '`' in line:
        try: pending=line.split('`',1)[1].rsplit('`',1)[0]
        except Exception: pending=None
    elif pending is not None:
        m=pat.search(line)
        if m:
            flags,sec,off=m.groups(); sec=int(sec,16); off=int(off)
            if sec==1 and 'function' in flags:
                syms.append((off,pending)); count+=1
            pending=None
rc=proc.wait()
err=proc.stderr.read() if proc.stderr else ''
syms.sort()
with open(out,'wb') as f: pickle.dump(syms,f,protocol=4)
print('rc',rc,'count',len(syms),'out',out,'err',err[-500:])
