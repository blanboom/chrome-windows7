@echo off
setlocal EnableExtensions
set "ROOT=C:\ChromeWin7Payload\"
set "LOG=C:\ChromeWin7-setup.log"
echo [%date% %time%] ChromeWin7 x64 install start>"%LOG%"

net session >nul 2>&1
if errorlevel 1 (
  echo Administrator rights are required.>>"%LOG%"
  echo Please run as administrator.
  exit /b 1
)

echo Installing VxKex>>"%LOG%"
"%ROOT%KexSetup_Release_1_2_3_2466.exe" /SILENTUNATTEND >>"%LOG%" 2>&1
if errorlevel 1 (
  echo VxKex installer failed>>"%LOG%"
  exit /b 3
)

set "KEXROOT=%SystemDrive%\Program Files\VxKex"
if not exist "%KEXROOT%\Kex64" (
  echo VxKex installation directory not found>>"%LOG%"
  exit /b 4
)

echo Applying VxKex compatibility patches>>"%LOG%"
set "VXP=C:\ChromeWin7Payload\VxKexPatches\"
echo VxKex patch source: %VXP%>>"%LOG%"
if not exist "%VXP%Kex64\KxBase.dll" (
  echo Missing patched KxBase.dll payload>>"%LOG%"
  exit /b 4
)
copy /y "%VXP%Kex64\KxBase.dll" "%KEXROOT%\Kex64\KxBase.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%VXP%Kex64\KxCryp.dll" "%KEXROOT%\Kex64\KxCryp.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%VXP%Kex64\KxUser.dll" "%KEXROOT%\Kex64\KxUser.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%VXP%Core64\KexDll.dll" "%SystemRoot%\System32\KexDll.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4

echo Staging official Chrome installer bootstrap>>"%LOG%"
if not exist "C:\ChromeWin7Bootstrap" mkdir "C:\ChromeWin7Bootstrap" >>"%LOG%" 2>&1
copy /y "%ROOT%ChromeOfflineInstaller.exe" "C:\ChromeWin7Bootstrap\ChromeOfflineInstaller.exe" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
set "IFEO=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
call :ConfigVxKex "%IFEO%\ChromeOfflineInstaller.exe"
if errorlevel 1 exit /b 4
call :ConfigVxKex "%IFEO%\setup.exe"
if errorlevel 1 exit /b 4
call :ConfigVxKex "%IFEO%\{VxKexPropagationVirtualKey}"
if errorlevel 1 exit /b 4
reg add "%IFEO%\GoogleChromeInstaller.exe" /v UseFilter /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
reg add "%IFEO%\GoogleChromeInstaller.exe\VxKex_ChromeWin7" /v FilterFullPath /t REG_SZ /d "C:\ChromeWin7Bootstrap\GoogleChromeInstaller.exe" /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
reg add "%IFEO%\GoogleChromeInstaller.exe\VxKex_ChromeWin7" /v GlobalFlag /t REG_DWORD /d 0x100 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
reg add "%IFEO%\GoogleChromeInstaller.exe\VxKex_ChromeWin7" /v VerifierFlags /t REG_DWORD /d 0x80000000 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
reg add "%IFEO%\GoogleChromeInstaller.exe\VxKex_ChromeWin7" /v VerifierDlls /t REG_SZ /d "KexDll.dll" /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
reg add "%IFEO%\GoogleChromeInstaller.exe\VxKex_ChromeWin7" /v KEX_WinVerSpoof /t REG_DWORD /d 4 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
reg add "%IFEO%\GoogleChromeInstaller.exe\VxKex_ChromeWin7" /v KEX_StrongVersionSpoof /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4

echo Running official Google Chrome enterprise installer>>"%LOG%"
msiexec.exe /i "%ROOT%googlechromestandaloneenterprise64.msi" /qn /norestart /l*v C:\ChromeWin7-official-msi.log >>"%LOG%" 2>&1
set "MSIRC=%ERRORLEVEL%"
echo official-msi-rc=%MSIRC%>>"%LOG%"
if not "%MSIRC%"=="0" if not "%MSIRC%"=="3010" (
  echo Official Chrome installer failed>>"%LOG%"
  exit /b 5
)

set "DEST=%SystemDrive%\Program Files (x86)\Google\Chrome\Application"
if not exist "%DEST%\chrome.exe" set "DEST=%SystemDrive%\Program Files\Google\Chrome\Application"
if not exist "%DEST%\chrome.exe" (
  echo Chrome was not installed by the official installer>>"%LOG%"
  exit /b 6
)

echo Patching official Chrome binaries for Windows 7 compatibility>>"%LOG%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%Patch-ChromeWin7-x64.ps1" -ChromeRoot "%DEST%" >>"%LOG%" 2>&1 <NUL
if errorlevel 1 (
  echo Chrome binary patch failed>>"%LOG%"
  exit /b 7
)
reg add "HKLM\SOFTWARE\Microsoft\WindowsRuntime\WellKnownContracts" /v "Windows.Foundation.UniversalApiContract" /t REG_DWORD /d 0x00130000 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 7

echo Installing API forwarding shims>>"%LOG%"
copy /y "%VXP%api-*.dll" "%DEST%\" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%VXP%d3d12.dll" "%DEST%\d3d12.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%VXP%dcomp.dll" "%DEST%\dcomp.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8

echo Writing VxKex IFEO configuration for chrome.exe>>"%LOG%"
set "IFEO=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
reg add "%IFEO%\{VxKexPropagationVirtualKey}" /v GlobalFlag /t REG_DWORD /d 0x100 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
reg add "%IFEO%\{VxKexPropagationVirtualKey}" /v VerifierFlags /t REG_DWORD /d 0x80000000 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
reg add "%IFEO%\{VxKexPropagationVirtualKey}" /v VerifierDlls /t REG_SZ /d "KexDll.dll" /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
reg add "%IFEO%\chrome.exe" /v UseFilter /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
reg add "%IFEO%\chrome.exe\VxKex_ChromeWin7" /v FilterFullPath /t REG_SZ /d "%DEST%\chrome.exe" /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
reg add "%IFEO%\chrome.exe\VxKex_ChromeWin7" /v GlobalFlag /t REG_DWORD /d 0x100 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
reg add "%IFEO%\chrome.exe\VxKex_ChromeWin7" /v VerifierFlags /t REG_DWORD /d 0x80000000 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
reg add "%IFEO%\chrome.exe\VxKex_ChromeWin7" /v VerifierDlls /t REG_SZ /d "KexDll.dll" /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
reg add "%IFEO%\chrome.exe\VxKex_ChromeWin7" /v KEX_WinVerSpoof /t REG_DWORD /d 4 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
reg add "%IFEO%\chrome.exe\VxKex_ChromeWin7" /v KEX_StrongVersionSpoof /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
call :ConfigVxKex "%IFEO%\chrome.exe"
if errorlevel 1 exit /b 9

set "VERDIR="
for /d %%D in ("%DEST%\*") do if exist "%%~fD\elevation_service.exe" set "VERDIR=%%~fD"
if defined VERDIR (
  copy /y "%VXP%api-*.dll" "%VERDIR%\" >>"%LOG%" 2>&1
  copy /y "%VXP%d3d12.dll" "%VERDIR%\d3d12.dll" >>"%LOG%" 2>&1
  copy /y "%VXP%dcomp.dll" "%VERDIR%\dcomp.dll" >>"%LOG%" 2>&1
  copy /y "%VXP%ncrypt-win7-x64.dll" "%VERDIR%\ncrypt.dll" >>"%LOG%" 2>&1
  if errorlevel 1 exit /b 8
  reg add "%IFEO%\elevation_service.exe" /v UseFilter /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
  if errorlevel 1 exit /b 9
  reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v FilterFullPath /t REG_SZ /d "%VERDIR%\elevation_service.exe" /f >>"%LOG%" 2>&1
  if errorlevel 1 exit /b 9
  reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v GlobalFlag /t REG_DWORD /d 0x100 /f >>"%LOG%" 2>&1
  if errorlevel 1 exit /b 9
  reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v VerifierFlags /t REG_DWORD /d 0x80000000 /f >>"%LOG%" 2>&1
  if errorlevel 1 exit /b 9
  reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v VerifierDlls /t REG_SZ /d "KexDll.dll" /f >>"%LOG%" 2>&1
  if errorlevel 1 exit /b 9
  reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v KEX_WinVerSpoof /t REG_DWORD /d 4 /f >>"%LOG%" 2>&1
  if errorlevel 1 exit /b 9
  reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v KEX_StrongVersionSpoof /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
  if errorlevel 1 exit /b 9
  call :ConfigVxKex "%IFEO%\elevation_service.exe"
  if errorlevel 1 exit /b 9
  for %%E in (chrome_proxy.exe chrome_pwa_launcher.exe elevated_tracing_service.exe notification_helper.exe os_update_handler.exe chrmstp.exe setup.exe) do (
    call :ConfigVxKex "%IFEO%\%%E"
    if errorlevel 1 exit /b 9
  )
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%Register-ChromeElevationService.ps1" -VersionDir "%VERDIR%" >>"%LOG%" 2>&1 <NUL
  if errorlevel 1 exit /b 10
)

echo Creating desktop shortcut>>"%LOG%"
set "SCVBS=%TEMP%\chromewin7-shortcut.vbs"
>"%SCVBS%" echo Set ws = CreateObject("WScript.Shell")
>>"%SCVBS%" echo Set sc = ws.CreateShortcut(ws.SpecialFolders("AllUsersDesktop") ^& "\Google Chrome (Win7).lnk")
>>"%SCVBS%" echo sc.TargetPath = "%DEST%\chrome.exe"
>>"%SCVBS%" echo sc.Arguments = "--enable-features=OptimizationHints,OnDeviceAiDefaultEnabled,Glic --enable-unsafe-webgpu --use-webgpu-adapter=swiftshader --enable-unsafe-swiftshader --use-gl=angle --use-angle=swiftshader --hide-crash-restore-bubble"
>>"%SCVBS%" echo sc.WorkingDirectory = "%DEST%"
>>"%SCVBS%" echo sc.IconLocation = "%DEST%\chrome.exe,0"
>>"%SCVBS%" echo sc.Save
cscript //nologo "%SCVBS%" >>"%LOG%" 2>&1
del /q "%SCVBS%" >nul 2>&1

echo [%date% %time%] install complete>>"%LOG%"
exit /b 0

:ConfigVxKex
reg add "%~1" /v GlobalFlag /t REG_DWORD /d 0x100 /f >>"%LOG%" 2>&1 || exit /b 1
reg add "%~1" /v VerifierFlags /t REG_DWORD /d 0x80000000 /f >>"%LOG%" 2>&1 || exit /b 1
reg add "%~1" /v VerifierDlls /t REG_SZ /d "KexDll.dll" /f >>"%LOG%" 2>&1 || exit /b 1
reg add "%~1" /v KEX_WinVerSpoof /t REG_DWORD /d 4 /f >>"%LOG%" 2>&1 || exit /b 1
reg add "%~1" /v KEX_StrongVersionSpoof /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1 || exit /b 1
reg add "%~1" /v KEX_DisableForChild /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1 || exit /b 1
reg add "%~1" /v KEX_DisableAppSpecific /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1 || exit /b 1
exit /b 0
