@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"
set "LOG=%TEMP%\ChromeWin7-setup.log"
echo [%date% %time%] ChromeWin7 x64 install start>"%LOG%"

net session >nul 2>&1
if errorlevel 1 (
  echo Administrator rights are required.>>"%LOG%"
  exit /b 1
)

rem ============ stage 1: VxKex runtime (files only, no nested installer) ============
echo Installing VxKex runtime>>"%LOG%"
set "KEXROOT=%SystemDrive%\Program Files\VxKex"
if not exist "%KEXROOT%\Kex64" mkdir "%KEXROOT%\Kex64" >>"%LOG%" 2>&1
if not exist "%KEXROOT%\Kex32" mkdir "%KEXROOT%\Kex32" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\Kex64\*.dll" "%KEXROOT%\Kex64\" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%ROOT%VxKexPatches\Core64\KexDll.dll" "%SystemRoot%\System32\KexDll.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%ROOT%VxKexPatches\Kex64\*.dll" "%SystemRoot%\System32\" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%ROOT%VxKexPatches\Kex32\*.dll" "%SystemRoot%\SysWOW64\" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%ROOT%VxKexPatches\Core32\KexDll.dll" "%SystemRoot%\SysWOW64\KexDll.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4

rem ============ stage 2: official Chrome offline installer (visible, native UX) ============
echo Running official Google Chrome offline installer>>"%LOG%"
set "IFEO=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
rem the installer must itself be allowed to run on win7: spoof via VxKex IFEO
call :ConfigVxKex "%IFEO%\ChromeOfflineInstaller.exe" "%TEMP%\ChromeOfflineInstaller.exe"
if errorlevel 1 exit /b 4
call :ConfigVxKex "%IFEO%\setup.exe"
if errorlevel 1 exit /b 4
call :ConfigVxKex "%IFEO%\{VxKexPropagationVirtualKey}"
if errorlevel 1 exit /b 4

copy /y "%ROOT%ChromeOfflineInstaller.exe" "%TEMP%\ChromeOfflineInstaller.exe" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
"%TEMP%\ChromeOfflineInstaller.exe" --system-level
set "INSTRC=%ERRORLEVEL%"
echo official-installer-rc=%INSTRC%>>"%LOG%"

set "DEST=%SystemDrive%\Program Files (x86)\Google\Chrome\Application"
if not exist "%DEST%\chrome.exe" set "DEST=%SystemDrive%\Program Files\Google\Chrome\Application"
if not exist "%DEST%\chrome.exe" (
  echo Chrome was not installed by the official installer>>"%LOG%"
  exit /b 6
)

rem locate version dir
for /d %%D in ("%DEST%\1*") do set "VERDIR=%%D"
if not defined VERDIR (
  echo Chrome version directory not found>>"%LOG%"
  exit /b 6
)

rem ============ stage 3: patch binaries + compatibility shims ============
echo Patching official Chrome binaries for Windows 7 compatibility>>"%LOG%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%Patch-ChromeWin7-x64.ps1" -ChromeRoot "%DEST%" >>"%LOG%" 2>&1 <NUL
if errorlevel 1 exit /b 7
reg add "HKLM\SOFTWARE\Microsoft\WindowsRuntime\WellKnownContracts" /v "Windows.Foundation.UniversalApiContract" /t REG_DWORD /d 0x00130000 /f >>"%LOG%" 2>&1

echo Installing API forwarding shims>>"%LOG%"
copy /y "%ROOT%VxKexPatches\api-*.dll" "%DEST%\" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\api-*.dll" "%VERDIR%\" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\d3d12.dll" "%DEST%\d3d12.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\dcomp.dll" "%DEST%\dcomp.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\ncrypt-win7-x64.dll" "%DEST%\ncrypt.dll" >>"%LOG%" 2>&1

rem win7fix shim: version.dll hijack chain (loads in every chrome.exe process)
copy /y "%ROOT%VxKexPatches\version-fix.dll" "%DEST%\version.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%ROOT%VxKexPatches\version-fix.dll" "%VERDIR%\version.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%SystemRoot%\System32\version.dll" "%DEST%\verorig.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%SystemRoot%\System32\version.dll" "%VERDIR%\verorig.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8

rem ============ stage 4: IFEO for chrome.exe ============
echo Writing VxKex IFEO configuration for chrome.exe>>"%LOG%"
reg add "%IFEO%\chrome.exe" /v UseFilter /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
call :ConfigVxKex "%IFEO%\chrome.exe" "%DEST%\chrome.exe"
if errorlevel 1 exit /b 9
reg add "%IFEO%\elevation_service.exe" /v UseFilter /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v FilterFullPath /t REG_SZ /d "%VERDIR%\elevation_service.exe" /f >>"%LOG%" 2>&1
reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v GlobalFlag /t REG_DWORD /d 0x100 /f >>"%LOG%" 2>&1
reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v VerifierFlags /t REG_DWORD /d 0x80000000 /f >>"%LOG%" 2>&1
reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v VerifierDlls /t REG_SZ /d "KexDll.dll" /f >>"%LOG%" 2>&1
reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v KEX_WinVerSpoof /t REG_DWORD /d 4 /f >>"%LOG%" 2>&1
reg add "%IFEO%\elevation_service.exe\VxKex_ChromeWin7" /v KEX_StrongVersionSpoof /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1

rem elevation service registration (cookie app-bound encryption)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%Register-ChromeElevationService.ps1" -VersionDir "%VERDIR%" >>"%LOG%" 2>&1 <NUL

rem ============ stage 5: disable chrome self-update (would overwrite the compat layer) ============
echo Disabling Google Update>>"%LOG%"
sc stop gupdate >>"%LOG%" 2>&1
sc config gupdate start= disabled >>"%LOG%" 2>&1
sc stop gupdatem >>"%LOG%" 2>&1
sc config gupdatem start= disabled >>"%LOG%" 2>&1
schtasks /change /tn "GoogleUpdateTaskMachineCore" /disable >>"%LOG%" 2>&1
schtasks /change /tn "GoogleUpdateTaskMachineUA" /disable >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Policies\Google\Update" /v UpdateDefault /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Policies\Google\Update" /v AutoUpdateCheckPeriodMinutes /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1

rem ============ stage 6: desktop icons - keep exactly one official icon ============
echo Cleaning up extra shortcuts>>"%LOG%"
del /f /q "%PUBLIC%\Desktop\Google Chrome (Win7).lnk" >>"%LOG%" 2>&1
del /f /q "%USERPROFILE%\Desktop\Google Chrome (Win7).lnk" >>"%LOG%" 2>&1
for /d %%U in ("%SystemDrive%\Users\*") do del /f /q "%%U\Desktop\Google Chrome (Win7).lnk" >>"%LOG%" 2>&1

rem nothing must remain in C:\ root
del /f /q "%TEMP%\ChromeOfflineInstaller.exe" >>"%LOG%" 2>&1

echo [%date% %time%] install complete>>"%LOG%"
exit /b 0

:ConfigVxKex
reg add "%~1" /v UseFilter /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 11
if not "%~2"=="" reg add "%~1\VxKex_ChromeWin7" /v FilterFullPath /t REG_SZ /d "%~2" /f >>"%LOG%" 2>&1
reg add "%~1\VxKex_ChromeWin7" /v GlobalFlag /t REG_DWORD /d 0x100 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 11
reg add "%~1\VxKex_ChromeWin7" /v VerifierFlags /t REG_DWORD /d 0x80000000 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 11
reg add "%~1\VxKex_ChromeWin7" /v VerifierDlls /t REG_SZ /d "KexDll.dll" /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 11
reg add "%~1\VxKex_ChromeWin7" /v KEX_WinVerSpoof /t REG_DWORD /d 4 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 11
reg add "%~1\VxKex_ChromeWin7" /v KEX_StrongVersionSpoof /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 11
exit /b 0
