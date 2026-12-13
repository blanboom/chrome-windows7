param(
  [Parameter(Mandatory=$true)][string]$VersionDir
)
$ErrorActionPreference = 'Stop'
$exe = Join-Path $VersionDir 'elevation_service.exe'
if (-not (Test-Path $exe)) { throw "elevation_service.exe not found: $exe" }

$serviceName = 'GoogleChromeElevationService'
$displayName = 'Google Chrome Elevation Service'
if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
  New-Service -Name $serviceName -BinaryPathName ('"' + $exe + '"') -DisplayName $displayName -StartupType Manual | Out-Null
  Write-Host "created $serviceName"
} else {
  $svcKey = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("SYSTEM\CurrentControlSet\Services\$serviceName")
  $svcKey.SetValue('ImagePath', '"' + $exe + '"', [Microsoft.Win32.RegistryValueKind]::ExpandString)
  $svcKey.Close()
  Write-Host "updated $serviceName"
}

$clsid = '{708860E0-F641-4611-8895-7D867DD3675B}'
$iid = '{1BF5208B-295F-4992-B5F4-3A9BB6494838}'
function Set-DefaultValue([string]$subkey, [string]$value) {
  $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($subkey)
  $key.SetValue($null, $value)
  $key.Close()
}
function Set-StringValue([string]$subkey, [string]$name, [string]$value) {
  $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($subkey)
  $key.SetValue($name, $value, [Microsoft.Win32.RegistryValueKind]::String)
  $key.Close()
}

Set-StringValue "SOFTWARE\Classes\CLSID\$clsid" 'AppID' $clsid
Set-StringValue "SOFTWARE\Classes\AppID\$clsid" 'LocalService' $serviceName
Set-DefaultValue "SOFTWARE\Classes\Interface\$iid" "Interface $iid"
Set-DefaultValue "SOFTWARE\Classes\Interface\$iid\ProxyStubClsid32" '{00020424-0000-0000-C000-000000000046}'
Set-DefaultValue "SOFTWARE\Classes\Interface\$iid\TypeLib" $iid
Set-StringValue "SOFTWARE\Classes\Interface\$iid\TypeLib" 'Version' '1.0'
Set-DefaultValue "SOFTWARE\Classes\TypeLib\$iid\1.0" "TypeLib for Interface $iid"
Set-DefaultValue "SOFTWARE\Classes\TypeLib\$iid\1.0\0\win32" $exe
Set-DefaultValue "SOFTWARE\Classes\TypeLib\$iid\1.0\0\win64" $exe
Write-Host 'elevation service COM registration complete'
