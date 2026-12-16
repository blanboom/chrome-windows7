import runpy, sys, shutil, tempfile, hashlib
from pathlib import Path
sys.path.insert(0, '/home/ubuntu/repos/chrome-windows7/src/installer')
mod = runpy.run_path('/home/ubuntu/repos/chrome-windows7/src/installer/build.py')
# reuse everything but swap stage() for v27-extracted payload + new w7k32
work = Path('/tmp/v28work')
if work.exists(): shutil.rmtree(work)
work.mkdir()
app = work / 'app'
shutil.copytree('/tmp/v27cab', app)
# swap in new w7k32 with --ignore-gpu-blocklist
shutil.copy('/tmp/w7build/w7k32.dll', app / 'w7k32.dll')
for vd in app.iterdir():
    if vd.is_dir() and vd.name.startswith('159.'):
        shutil.copy('/tmp/w7build/w7k32.dll', vd / 'w7k32.dll')
print('staged, files:', sum(1 for _ in app.rglob('*') if _.is_file()))
license_text = mod['fetch_sources'](work)
count = mod['cabinet'](work, app)
print('cabinet files:', count)
mod['compile_installer'](work, mod['VERSION'], count, license_text, Path('/home/ubuntu/win7build/ChromeWin7-Setup-v28.exe'))
print('DONE')
