import subprocess, os, sys

ZIG = 'tools/zig-windows-x86_64-0.13.0/zig.exe'
INC = 'tools/zig-windows-x86_64-0.13.0/lib/libc/include/any-windows-any'
SRC = 'src/apiset/apiset_impl.c'
OUT = 'dist/cw7'

# dll name -> exports. Forward syntax Name=dll.Func in def.
DLLS = {
    'api-ms-win-core-winrt-string-l1-1-0.dll': '''EXPORTS
WindowsCreateString
WindowsCreateStringReference
WindowsDeleteString
WindowsGetStringRawBuffer
''',
    'api-ms-win-core-synch-l1-2-0.dll': '''EXPORTS
WaitOnAddress
WakeByAddressSingle
WakeByAddressAll
''',
    'api-ms-win-core-realtime-l1-1-1.dll': '''EXPORTS
QueryUnbiasedInterruptTimePrecise
QueryInterruptTimePrecise
''',
    'api-ms-win-core-handle-l1-1-0.dll': '''EXPORTS
CompareObjectHandles
''',
    'api-ms-win-shcore-scaling-l1-1-1.dll': '''EXPORTS
GetDpiForMonitor
GetScaleFactorForMonitor
SetProcessDpiAwareness
''',
    'api-ms-win-power-base-l1-1-0.dll': '''EXPORTS
CallNtPowerInformation=powrprof.CallNtPowerInformation
PowerDeterminePlatformRoleEx
''',
    'api-ms-win-power-setting-l1-1-0.dll': '''EXPORTS
PowerGetActiveScheme=powrprof.PowerGetActiveScheme
PowerReadACValue=powrprof.PowerReadACValue
PowerReadDCValue=powrprof.PowerReadDCValue
''',
    'api-ms-win-core-winrt-l1-1-0.dll': None,  # built separately from winrt.c
}

os.makedirs('tmp/apiset-defs', exist_ok=True)
for dll, defsrc in DLLS.items():
    if defsrc is None:
        continue
    deffile = 'tmp/apiset-defs/' + dll.replace('.dll', '.def')
    open(deffile, 'w').write(defsrc)
    out = os.path.join(OUT, dll)
    cmd = [ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-shared', '-nostdlib',
           '-O2', '-s', '-I' + INC, '-o', out, SRC, deffile,
           '-lkernel32', '-luser32', '-lgdi32', '-Wl,-e,DllMainCRTStartup']
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print('FAIL', dll)
        print(r.stderr[:2000])
        sys.exit(1)
    sz = os.path.getsize(out)
    print('OK', dll, sz)
# winrt
r = subprocess.run([ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-shared', '-nostdlib',
                    '-O2', '-s', '-I' + INC, '-o', OUT + '/api-ms-win-core-winrt-l1-1-0.dll',
                    'src/apiset/winrt.c', 'src/apiset/winrt.def', '-lole32',
                    '-Wl,-e,DllMainCRTStartup'], capture_output=True, text=True)
print('winrt', 'OK' if r.returncode == 0 else r.stderr[:1000])
