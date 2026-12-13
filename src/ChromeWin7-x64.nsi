Unicode true
Name "Google Chrome"
OutFile "C:\Users\Administrator\repos\chrome-win7-runtime\dist\ChromeWin7-x64-setup.exe"
InstallDir "$TEMP\ChromeWin7Setup"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails hide
BrandingText "Google Chrome for Windows 7 - offline installer"

VIProductVersion "159.0.8154.59"
VIAddVersionKey "ProductName" "Google Chrome"
VIAddVersionKey "CompanyName" "Google LLC"
VIAddVersionKey "FileDescription" "Google Chrome Offline Installer (Windows 7 compatible)"
VIAddVersionKey "FileVersion" "159.0.8154.59"

Section "Install"
  SetOutPath "$INSTDIR"
  File "C:\Users\Administrator\repos\chrome-win7-runtime\dist\pkg-stage-x64\Install-ChromeWin7-x64.cmd"
  File "C:\Users\Administrator\repos\chrome-win7-runtime\dist\pkg-stage-x64\Register-ChromeElevationService.ps1"

  SetOutPath "$INSTDIR\Chrome-bin"
  File /r "C:\Users\Administrator\repos\chrome-win7-runtime\dist\pkg-stage-x64\Chrome-bin\*"

  SetOutPath "$INSTDIR\cw7"
  File "C:\Users\Administrator\repos\chrome-win7-runtime\dist\pkg-stage-x64\cw7\*.dll"

  SetOutPath "$INSTDIR"
  ExecWait '"$WINDIR\Sysnative\cmd.exe" /c ""$INSTDIR\Install-ChromeWin7-x64.cmd""' $0
  IntCmp $0 0 done
    MessageBox MB_ICONSTOP "Setup failed with exit code $0. See %TEMP%\ChromeWin7-setup.log."
    Abort "Setup failed."
  done:
SectionEnd
