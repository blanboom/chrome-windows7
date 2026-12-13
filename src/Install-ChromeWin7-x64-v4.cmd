@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"
set "LOG=%TEMP%\ChromeWin7-setup.log"
echo [%date% %time%] install start (v4, self-contained compat layer)>"%LOG%"

net session >nul 2>&1
if errorlevel 1 exit /b 1

rem ============ 1. Chrome binaries (official google build, compat-patched) ============
echo copying chrome binaries>>"%LOG%"
set "DEST=%SystemDrive%\Program Files\Google\Chrome\Application"
if not exist "%DEST%" mkdir "%DEST%" >>"%LOG%" 2>&1
xcopy /e /i /y /q "%ROOT%Chrome-bin\*" "%DEST%\" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 5
for /d %%D in ("%DEST%\1*") do set "VERDIR=%%D"
if not defined VERDIR exit /b 6

rem ============ 2. own compatibility layer: proxy dlls + shims, zero vxkex ============
echo installing compat layer>>"%LOG%"
copy /y "%ROOT%cw7\w7*.dll" "%DEST%\" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 7
copy /y "%ROOT%cw7\w7*.dll" "%VERDIR%\" >>"%LOG%" 2>&1
copy /y "%ROOT%cw7\api-*.dll" "%DEST%\" >>"%LOG%" 2>&1
copy /y "%ROOT%cw7\api-*.dll" "%VERDIR%\" >>"%LOG%" 2>&1
copy /y "%ROOT%cw7\d3d12.dll" "%DEST%\d3d12.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%cw7\dcomp.dll" "%DEST%\dcomp.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%cw7\d3d12.dll" "%VERDIR%\d3d12.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%cw7\dcomp.dll" "%VERDIR%\dcomp.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%cw7\ncrypt-win7-x64.dll" "%DEST%\ncrypt.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%cw7\ncrypt-win7-x64.dll" "%VERDIR%\ncrypt.dll" >>"%LOG%" 2>&1
copy /y "%ROOT%cw7\version-fix.dll" "%DEST%\version.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%ROOT%cw7\version-fix.dll" "%VERDIR%\version.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%SystemRoot%\System32\version.dll" "%DEST%\verorig.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8
copy /y "%SystemRoot%\System32\version.dll" "%VERDIR%\verorig.dll" >>"%LOG%" 2>&1
if errorlevel 1 exit /b 8

rem elevation service (cookie app-bound encryption)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%Register-ChromeElevationService.ps1" -VersionDir "%VERDIR%" >>"%LOG%" 2>&1 <NUL

rem ============ 3. official-style registration: StartMenuInternet, App Paths, uninstall ============
echo registering chrome>>"%LOG%"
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

rem chrome version keys
reg add "HKLM\SOFTWARE\Google\Chrome" /v Version /t REG_SZ /d "159.0.8154.59" /f >>"%LOG%" 2>&1

rem uninstall entry
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v DisplayName /t REG_SZ /d "Google Chrome" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v DisplayIcon /t REG_SZ /d "%DEST%\chrome.exe,0" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v DisplayVersion /t REG_SZ /d "159.0.8154.59" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v Publisher /t REG_SZ /d "Google LLC" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v InstallLocation /t REG_SZ /d "%DEST%" /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v NoModify /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome" /v NoRepair /t REG_DWORD /d 1 /f >>"%LOG%" 2>&1

rem ============ 4. exactly one official desktop+startmenu shortcut ============
echo shortcuts>>"%LOG%"
for /d %%U in ("%SystemDrive%\Users\*") do del /f /q "%%U\Desktop\Google Chrome (Win7).lnk" >>"%LOG%" 2>&1
del /f /q "%PUBLIC%\Desktop\Google Chrome (Win7).lnk" >>"%LOG%" 2>&1
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ws=New-Object -ComObject WScript.Shell;$sc=$ws.CreateShortcut('%PUBLIC%\Desktop\Google Chrome.lnk');$sc.TargetPath='%DEST%\chrome.exe';$sc.WorkingDirectory='%DEST%';$sc.IconLocation='%DEST%\chrome.exe,0';$sc.Save();$sm=\"$env:ProgramData\Microsoft\Windows\Start Menu\Programs\";if(-not(Test-Path $sm)){exit 0};$sc2=$ws.CreateShortcut(\"$sm\Google Chrome.lnk\");$sc2.TargetPath='%DEST%\chrome.exe';$sc2.WorkingDirectory='%DEST%';$sc2.IconLocation='%DEST%\chrome.exe,0';$sc2.Save()" >>"%LOG%" 2>&1

rem ============ 5. disable chrome self-update ============
echo disabling update>>"%LOG%"
sc stop gupdate >>"%LOG%" 2>&1
sc config gupdate start= disabled >>"%LOG%" 2>&1
sc stop gupdatem >>"%LOG%" 2>&1
sc config gupdatem start= disabled >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Policies\Google\Update" /v UpdateDefault /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Policies\Google\Update" /v AutoUpdateCheckPeriodMinutes /t REG_DWORD /d 0 /f >>"%LOG%" 2>&1

echo [%date% %time%] install complete>>"%LOG%"
exit /b 0
