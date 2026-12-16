import runpy, sys, shutil
from pathlib import Path
sys.path.insert(0, '/home/ubuntu/repos/chrome-windows7/src/installer')
mod = runpy.run_path('/home/ubuntu/repos/chrome-windows7/src/installer/build.py')
luid = runpy.run_path('/home/ubuntu/repos/chrome-windows7/src/cw7/patch-webgpu-luid.py')
work = Path('/tmp/v29work')
if work.exists(): shutil.rmtree(work)
work.mkdir()
app = work / 'app'
shutil.copytree('/tmp/v27cab', app)
# new w7k32 with webgpu adapter-backend injection
shutil.copy('/tmp/w7k32-new.dll', app / 'w7k32.dll')
for vd in app.iterdir():
    if vd.is_dir() and vd.name.startswith('159.'):
        shutil.copy('/tmp/w7k32-new.dll', vd / 'w7k32.dll')
        # LUID gate patch on chrome.dll
        cdll = vd / 'chrome.dll'
        cdll.write_bytes(luid['patch'](cdll.read_bytes(), str(cdll)))
        print('luid-patched', cdll)
print('staged, files:', sum(1 for _ in app.rglob('*') if _.is_file()))
license_text = mod['fetch_sources'](work)
count = mod['cabinet'](work, app)
print('cabinet files:', count)
mod['compile_installer'](work, mod['VERSION'], count, license_text, Path('/home/ubuntu/win7build/ChromeWin7-Setup-v29.exe'))
print('DONE')
