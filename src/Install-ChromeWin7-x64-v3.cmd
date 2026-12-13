@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"
set "LOG=%TEMP%\ChromeWin7-setup.log"
echo [%date% %time%] install start>"%LOG%"

net session >nul 2>&1
if errorlevel 1 exit /b 1

rem ============ 1. VxKex runtime files - official layout in Program Files\VxKex ============
echo vxkex runtime>>"%LOG%"
set "KEXDIR=%SystemDrive%\Program Files\VxKex"
if not exist "%KEXDIR%\Kex64" mkdir "%KEXDIR%\Kex64" >>"%LOG%" 2>&1
if not exist "%KEXDIR%\Kex32" mkdir "%KEXDIR%\Kex32" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\Kex64\*.dll" "%KEXDIR%\Kex64\" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%ROOT%VxKexPatches\Kex32\*.dll" "%KEXDIR%\Kex32\" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%ROOT%VxKexPatches\Core64\CpiwBypa.dll" "%KEXDIR%\CpiwBypa.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\Core32\CpiwBypa.dll" "%KEXDIR%\CpiwBp32.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\Core64\CpiwBypaLdr.exe" "%KEXDIR%\CpiwBypaLdr.exe" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
rem only KexDll.dll belongs in system dirs (matches reference install exactly)
copy /y "%ROOT%VxKexPatches\Core64\KexDll.dll" "%SystemRoot%\System32\KexDll.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
copy /y "%ROOT%VxKexPatches\Core32\KexDll.dll" "%SystemRoot%\SysWOW64\KexDll.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
rem remove stray runtime dlls an older layout may have dropped in system dirs
for %%F in (KxAdvapi.dll KxBase.dll KxCom.dll KxCrt.dll KxCryp.dll KxDw.dll KxDx.dll KxMi.dll KxNet.dll KxNt.dll KxSChanl.dll KxUia.dll KxUser.dll dwrw10.dll icuuc.dll mfdevmgr.dll mshtmlmedia.dll msvcp_win.dll ucrtbase.dll) do (
  del /f /q "%SystemRoot%\System32\%%F" >>"%LOG%" 2>&1
  del /f /q "%SystemRoot%\SysWOW64\%%F" >>"%LOG%" 2>&1
)
rem KexDir is required: KexDll appends <KexDir>\Kex64 to the target process dll search path
reg add "HKLM\SOFTWARE\VXsoft\VxKex" /v KexDir /t REG_SZ /d "%KEXDIR%" /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 4
reg add "HKLM\SOFTWARE\VXsoft\VxKex" /v LogDir /t REG_SZ /d "%ProgramData%\VxKex\Logs" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\VXsoft\VxKex" /v InstalledVersion /t REG_DWORD /d 0x800009a2 /f >>"%LOG%" 2>&1
if not exist "%ProgramData%\VxKex\Logs" mkdir "%ProgramData%\VxKex\Logs" >>"%LOG%" 2>&1

rem ============ 2. Chrome binaries (pre-patched, official google build) ============
echo copying chrome binaries>>"%LOG%"
set "DEST=%SystemDrive%\Program Files\Google\Chrome\Application"
if not exist "%DEST%" mkdir "%DEST%" >>"%LOG%" 2>&1
xcopy /e /i /y /q "%ROOT%Chrome-bin\*" "%DEST%\" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 5
for /d %%D in ("%DEST%\1*") do set "VERDIR=%%D"
if not defined VERDIR exit /b 6

rem ============ 3. compatibility shims into chrome dirs ============
echo installing shims>>"%LOG%"
copy /y "%ROOT%VxKexPatches\api-*.dll" "%DEST%\" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\api-*.dll" "%VERDIR%\" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\d3d12.dll" "%DEST%\d3d12.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\dcomp.dll" "%DEST%\dcomp.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\ncrypt-win7-x64.dll" "%DEST%\ncrypt.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%VxKexPatches\version-fix.dll" "%DEST%\version.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%ROOT%VxKexPatches\version-fix.dll" "%VERDIR%\version.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%SystemRoot%\System32\version.dll" "%DEST%\verorig.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%SystemRoot%\System32\version.dll" "%VERDIR%\verorig.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8

rem ============ 4. VxKex IFEO for chrome.exe (+elevation service) ============
echo ifeo>>"%LOG%"
set "IFEO=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
reg add "%IFEO%\chrome.exe" /v UseFilter /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 9
call :ConfigVxKex "%IFEO%\chrome.exe" "%DEST%\chrome.exe"
if errorlevel 1 exit /b 9
reg add "%IFEO%\elevation_service.exe" /v UseFilter /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
call :ConfigVxKex "%IFEO%\elevation_service.exe" "%VERDIR%\elevation_service.exe"
call :ConfigVxKex "%IFEO%\chrome_proxy.exe" "%VERDIR%\chrome_proxy.exe"
call :ConfigVxKex "%IFEO%\chrome_pwa_launcher.exe" "%VERDIR%\chrome_pwa_launcher.exe"
call :ConfigVxKex "%IFEO%\notification_helper.exe" "%VERDIR%\notification_helper.exe"
reg add "HKLM\SOFTWARE\Microsoft\WindowsRuntime\WellKnownContracts" /v "Windows.Foundation.UniversalApiContract" /t REG_DWORD /d 0x00130000 /f >>"%LOG%" 2>&1

rem ============ 4b. CPIW version-check bypass loader: logon task + start now ============
echo cpiw task>>"%LOG%"
schtasks /create /tn "VxKex NEXT CPIW Version Check Bypass DLL Loader Task" /xml "%ROOT%cpiw-task.xml" /f >>"%LOG%" 2>&1
start "" /min "%KEXDIR%\CpiwBypaLdr.exe" /START >>"%LOG%" 2>&1

rem elevation service (cookie app-bound encryption)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%Register-ChromeElevationService.ps1" -VersionDir "%VERDIR%" >>"%LOG%" 2>&1 <NUL

rem ============ 5. official-style registration: StartMenuInternet, App Paths, uninstall ============
echo registering chrome>>"%LOG%"
set "SMI=HKLM\SOFTWARE\Clients\StartMenuInternet\chrome.exe"
rem canonical google key name is "Google Chrome" - register both aliases for max compat
set "SMIG=HKLM\SOFTWARE\Clients\StartMenuInternet\Google Chrome"
reg add "%SMIG%" /ve /t REG_SZ /d "Google Chrome" /f >>"%LOG%" 2>&1
reg add "%SMIG%\DefaultIcon" /ve /t REG_SZ /d "%DEST%\chrome.exe,0" /f >>"%LOG%" 2>&1
reg add "%SMIG%\shell\open\command" /ve /t REG_SZ /d "\"%DEST%\chrome.exe\"" /f >>"%LOG%" 2>&1
reg add "%SMIG%\shell\properties\command" /ve /t REG_SZ /d "\"%DEST%\chrome.exe\" --show-eula" /f >>"%LOG%" 2>&1
reg add "%SMIG%\InstallInfo" /v IconsVisible /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
reg add "%SMIG%\InstallInfo" /v ReinstallCommand /t REG_SZ /d "\"%DEST%\chrome.exe\" --make-default-browser" /f >>"%LOG%" 2>&1
reg add "%SMIG%\InstallInfo" /v HideIconsCommand /t REG_SZ /d "\"%DEST%\chrome.exe\" --hide-icons" /f >>"%LOG%" 2>&1
reg add "%SMIG%\InstallInfo" /v ShowIconsCommand /t REG_SZ /d "\"%DEST%\chrome.exe\" --show-icons" /f >>"%LOG%" 2>&1
reg add "%SMIG%\Capabilities" /v ApplicationName /t REG_SZ /d "Google Chrome" /f >>"%LOG%" 2>&1
reg add "%SMIG%\Capabilities" /v ApplicationDescription /t REG_SZ /d "Access the web with Google Chrome" /f >>"%LOG%" 2>&1
reg add "%SMIG%\Capabilities" /v ApplicationIcon /t REG_SZ /d "%DEST%\chrome.exe,0" /f >>"%LOG%" 2>&1
reg add "%SMIG%\Capabilities\URLAssociations" /v http /t REG_SZ /d "ChromeHTML" /f >>"%LOG%" 2>&1
reg add "%SMIG%\Capabilities\URLAssociations" /v https /t REG_SZ /d "ChromeHTML" /f >>"%LOG%" 2>&1
reg add "%SMIG%\Capabilities\FileAssociations" /v .htm /t REG_SZ /d "ChromeHTML" /f >>"%LOG%" 2>&1
reg add "%SMIG%\Capabilities\FileAssociations" /v .html /t REG_SZ /d "ChromeHTML" /f >>"%LOG%" 2>&1
reg add "%SMIG%\Capabilities\Startmenu" /v StartMenuInternet /t REG_SZ /d "chrome.exe" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\RegisteredApplications" /v "chrome.exe" /t REG_SZ /d "SOFTWARE\Clients\StartMenuInternet\Google Chrome\Capabilities" /f >>"%LOG%" 2>&1

rem progid ChromeHTML
reg add "HKCR\ChromeHTML" /ve /t REG_SZ /d "Chrome HTML Document" /f >>"%LOG%" 2>&1
reg add "HKCR\ChromeHTML" /v AppUserModelId /t REG_SZ /d "Chrome" /f >>"%LOG%" 2>&1
reg add "HKCR\ChromeHTML\DefaultIcon" /ve /t REG_SZ /d "%DEST%\chrome.exe,0" /f >>"%LOG%" 2>&1
reg add "HKCR\ChromeHTML\shell\open\command" /ve /t REG_SZ /d "\"%DEST%\chrome.exe\" -- \"%%1\"" /f >>"%LOG%" 2>&1
reg add "HKCR\ChromeHTML\Application" /v AppUserModelId /t REG_SZ /d "Chrome" /f >>"%LOG%" 2>&1
reg add "HKCR\ChromeHTML\Application" /v ApplicationIcon /t REG_SZ /d "%DEST%\chrome.exe,0" /f >>"%LOG%" 2>&1

rem app paths
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe" /ve /t REG_SZ /d "%DEST%\chrome.exe" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe" /v Path /t REG_SZ /d "%DEST%" /f >>"%LOG%" 2>&1

rem chrome version keys (official installer writes these)
reg add "HKLM\SOFTWARE\Google\Chrome" /v Version /t REG_SZ /d "159.0.8154.59" /f >>"%LOG%" 2>&1

rem uninstall entry
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v DisplayName /t REG_SZ /d "Google Chrome" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v DisplayIcon /t REG_SZ /d "%DEST%\chrome.exe,0" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v DisplayVersion /t REG_SZ /d "159.0.8154.59" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v Publisher /t REG_SZ /d "Google LLC" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v InstallLocation /t REG_SZ /d "%DEST%" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v NoModify /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v NoRepair /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1

rem ============ 6. exactly one official desktop+startmenu shortcut ============
echo shortcuts>>"%LOG%"
for /d %%U in ("%SystemDrive%\Users\*") do del /f /q "%%U\Desktop\Google Chrome (Win7).lnk" >>"%LOG%" 2>&1
del /f /q "%PUBLIC%\Desktop\Google Chrome (Win7).lnk" >>"%LOG%" 2>&1
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ws=New-Object -ComObject WScript.Shell;$sc=$ws.CreateShortcut('%PUBLIC%\Desktop\Google Chrome.lnk');$sc.TargetPath='%DEST%\chrome.exe';$sc.WorkingDirectory='%DEST%';$sc.IconLocation='%DEST%\chrome.exe,0';$sc.Save();$sm=\"$env:ProgramData\Microsoft\Windows\Start Menu\Programs\";if(-not(Test-Path $sm)){exit 0};$sc2=$ws.CreateShortcut(\"$sm\Google Chrome.lnk\");$sc2.TargetPath='%DEST%\chrome.exe';$sc2.WorkingDirectory='%DEST%';$sc2.IconLocation='%DEST%\chrome.exe,0';$sc2.Save()" >>"%LOG%" 2>&1

rem ============ 7. disable chrome self-update ============
echo disabling update>>"%LOG%"
sc stop gupdate >>"%LOG%" 2>&1
sc config gupdate start= disabled >>"%LOG%" 2>&1
sc stop gupdatem >>"%LOG%" 2>&1
sc config gupdatem start= disabled >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Policies\Google\Update" /v UpdateDefault /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Policies\Google\Update" /v AutoUpdateCheckPeriodMinutes /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1

echo [%date% %time%] install complete>>"%LOG%"
exit /b 0

:ConfigVxKex
reg add "%~1" /v UseFilter /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
if errorlevel 1 exit /b 11
rem settings must exist on BOTH the main key and the filter subkey (matches working reference)
reg add "%~1" /v GlobalFlag /t REG_DWORD /d 0x100 /f >>"%LOG%" 2>&1
reg add "%~1" /v VerifierFlags /t REG_DWORD /d 0x80000000 /f >>"%LOG%" 2>&1
reg add "%~1" /v VerifierDlls /t REG_SZ /d "KexDll.dll" /f >>"%LOG%" 2>&1
reg add "%~1" /v KEX_WinVerSpoof /t REG_DWORD /d 4 /f >>"%LOG%" 2>&1
reg add "%~1" /v KEX_StrongVersionSpoof /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
reg add "%~1" /v KEX_DisableForChild /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1
reg add "%~1" /v KEX_DisableAppSpecific /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1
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
