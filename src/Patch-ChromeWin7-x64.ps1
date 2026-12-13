param(
  [string]$ChromeRoot = "${env:ProgramFiles(x86)}\Google\Chrome\Application"
)
$ErrorActionPreference = 'Stop'

function Write-U16($stream, [int64]$offset, [int]$value) {
  $stream.Position = $offset
  $stream.WriteByte([byte]($value -band 0xff))
  $stream.WriteByte([byte]([math]::Floor($value / 256) -band 0xff))
}

function Patch-PeVersion([string]$path) {
  $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
  try {
    $b = New-Object byte[] 4
    $fs.Position = 0x3c
    [void]$fs.Read($b, 0, 4)
    $pe = [BitConverter]::ToInt32($b, 0)
    $opt = [int64]($pe + 24)
    Write-U16 $fs ($opt + 40) 6
    Write-U16 $fs ($opt + 42) 1
    Write-U16 $fs ($opt + 48) 6
    Write-U16 $fs ($opt + 50) 1
  } finally {
    $fs.Close()
  }
  Write-Host "patched-pe $path"
}

function Hex-Bytes([string]$hex) {
  $out = New-Object byte[] ($hex.Length / 2)
  for ($i = 0; $i -lt $out.Length; $i++) {
    $out[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
  }
  return $out
}

function Test-BytesAt($stream, [int64]$offset, [byte[]]$expect) {
  $buf = New-Object byte[] $expect.Length
  $stream.Position = $offset
  [void]$stream.Read($buf, 0, $buf.Length)
  for ($i = 0; $i -lt $expect.Length; $i++) {
    if ($buf[$i] -ne $expect[$i]) { return $false }
  }
  return $true
}

function Write-BytesAt($stream, [int64]$offset, [byte[]]$bytes) {
  $stream.Position = $offset
  $stream.Write($bytes, 0, $bytes.Length)
}

function Patch-PlatformVersionHint([string]$path) {
  # On Win7 Chromium's Kernel32Version() path can only represent the oldest
  # Win10 UniversalApiContract. Route the UA-CH platform_version lookup to the
  # WellKnownContracts registry path used by RS5+ instead.
  $cmpOff = 0xb4b85b
  $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
  try {
    if (Test-BytesAt $fs $cmpOff (Hex-Bytes '03')) {
      Write-Host "platform-version hint already patched $path"
    } else {
      if (-not (Test-BytesAt $fs ($cmpOff - 2) (Hex-Bytes '83f80c'))) { throw "chrome.dll platform-version callsite mismatch" }
      Write-BytesAt $fs $cmpOff (Hex-Bytes '03')
    }
  } finally {
    $fs.Close()
  }
  Write-Host "patched-platform-version $path"
}

function Patch-WindowStation([string]$path) {
  $callsiteOff = 0x2ac36f5
  $caveOff = 0x1043307e
  $callOrig = Hex-Bytes '31c931d241b808000080ff1573f5c00f'
  $jump = Hex-Bytes 'e984f9960d9090909090909090909090'
  $cave = Hex-Bytes ('4881ec800000004c894c2450c744242073006200c74424246f007800c74424285f007700c744242c73007400c744243061005f0066c74424440000ff15c179140289c2b9080000004c8d54244289d083e00f83f80a720583c057eb0383c030664189024983ea02c1ea04ffc975df488d4c242031d241b8080000804c8b4c2450ff1574fb29024881c480000000e9f50569f2')
  $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
  try {
    if (Test-BytesAt $fs $callsiteOff $jump) {
      Write-Host "winstation patch already present $path"
    } else {
      if (-not (Test-BytesAt $fs $callsiteOff $callOrig)) { throw "chrome.dll callsite mismatch" }
      Write-BytesAt $fs $callsiteOff $jump
    }
    Write-BytesAt $fs $caveOff $cave
  } finally {
    $fs.Close()
  }
  Write-Host "patched-winstation $path"
}

if (-not (Test-Path $ChromeRoot)) { throw "Chrome root not found: $ChromeRoot" }
$ver = Get-ChildItem $ChromeRoot | Where-Object { $_.PSIsContainer -and $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } | Sort-Object Name -Descending | Select-Object -First 1
if (-not $ver) { throw "Chrome version directory not found" }
$exes = @(
  (Join-Path $ChromeRoot 'chrome.exe'),
  (Join-Path $ChromeRoot 'chrome_proxy.exe'),
  (Join-Path $ver.FullName 'chrome_pwa_launcher.exe'),
  (Join-Path $ver.FullName 'elevated_tracing_service.exe'),
  (Join-Path $ver.FullName 'elevation_service.exe'),
  (Join-Path $ver.FullName 'notification_helper.exe'),
  (Join-Path $ver.FullName 'os_update_handler.exe'),
  (Join-Path $ver.FullName 'Installer\chrmstp.exe'),
  (Join-Path $ver.FullName 'Installer\setup.exe')
)
foreach ($exe in $exes) { if (Test-Path $exe) { Patch-PeVersion $exe } }
$chromeDll = Join-Path $ver.FullName 'chrome.dll'
Patch-WindowStation $chromeDll
Patch-PlatformVersionHint $chromeDll
Write-Host "patch-complete $($ver.Name)"
