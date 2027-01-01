[CmdletBinding()]
param(
  [string]$ReleaseBase = $env:OPAL_RELEASE_BASE,
  [string]$InstallDir = $env:OPAL_INSTALL_DIR,
  [switch]$Yes,
  [switch]$StaticOnly,
  [switch]$NoPath,
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$OpalArgs
)

$ErrorActionPreference = 'Stop'
$DefaultReleaseBase = 'https://github.com/KittyHitty/opal/releases/latest/download'
$PublicKeyXml = @'
<?xml version="1.0" encoding="UTF-8"?>
<RSAKeyValue>
  <Modulus>uQkyipnwAH9+mqU0O4y4FoBDc+Zc6xZv/19430wmfpLkbsKMxnGAXuRzfxw0XVgrTmIrKoFDa+erraeIcNth/UqVR9Iflwo9vZt0red31RSPz6Rfs4wnRdEXdBIRAX/64smpu6hBw6RDmJC4aCMXAQ0zhw+Fa54c6CPq5LghHtjXtGjJDrA1aXy8EBhSFbeK78ArG1smEAMvg9AmIpws/SXIDCwey58ADHdsybP98bPX9Ya4DoyvDqNRJL7eqTonubnMCfz1zfb6R/aMW67GC8G+N3wCp7h3e8w+qgJUGVv3F/hobD3yYDytk1cTgUESF0JK2VwtR71qdic8itUnAQ==</Modulus>
  <Exponent>AQAB</Exponent>
</RSAKeyValue>
'@

if ([string]::IsNullOrWhiteSpace($ReleaseBase)) {
  $localRelease = Join-Path $PSScriptRoot 'dist\release'
  if (Test-Path (Join-Path $localRelease 'manifest.json')) { $ReleaseBase = $localRelease }
  else { $ReleaseBase = $DefaultReleaseBase }
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
  if ($env:LOCALAPPDATA) { $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\Opal' }
  else { $InstallDir = Join-Path $HOME '.local\bin' }
}
$ReleaseBase = $ReleaseBase.TrimEnd('/')
$tempDir = Join-Path ([IO.Path]::GetTempPath()) ("opal-install-" + [Guid]::NewGuid().ToString('N'))
$archive = $null

function Get-ReleaseBytes([string]$Name) {
  if ($ReleaseBase -match '^https?://') {
    $out = Join-Path $tempDir $Name
    Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseBase/$Name" -OutFile $out
    return [IO.File]::ReadAllBytes($out)
  }
  $path = Join-Path $ReleaseBase $Name
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "release file not found: $path" }
  return [IO.File]::ReadAllBytes($path)
}

function Get-ReleaseFile([string]$Name, [string]$Destination) {
  if ($ReleaseBase -match '^https?://') {
    Invoke-WebRequest -UseBasicParsing -Uri "$ReleaseBase/$Name" -OutFile $Destination
    return
  }
  $path = Join-Path $ReleaseBase $Name
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "release file not found: $path" }
  Copy-Item -LiteralPath $path -Destination $Destination -Force
}

function Get-HostArch {
  try {
    $arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
  } catch {
    $arch = $env:PROCESSOR_ARCHITECTURE
  }
  switch -Regex ($arch) {
    '^(X64|AMD64)$' { return 'amd64' }
    '^(Arm64|ARM64)$' { return 'arm64' }
    default { throw "unsupported architecture: $arch" }
  }
}

try {
  New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
  Write-Host 'Verifying Opal release manifest...'
  $manifestBytes = Get-ReleaseBytes 'manifest.json'
  $sigText = [Text.Encoding]::UTF8.GetString((Get-ReleaseBytes 'manifest.sig')).Trim()
  $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
  try {
    $rsa.FromXmlString($PublicKeyXml)
    $valid = $rsa.VerifyData(
      $manifestBytes,
      [System.Security.Cryptography.SHA256]::Create(),
      [Convert]::FromBase64String($sigText)
    )
  } finally {
    $rsa.Dispose()
  }
  if (-not $valid) { throw 'manifest signature verification failed' }

  $manifest = ([Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json)
  $arch = Get-HostArch
  $artifact = $manifest.artifacts | Where-Object { $_.os -eq 'windows' -and $_.arch -eq $arch } | Select-Object -First 1
  if (-not $artifact) { throw "no Windows/$arch build in release $($manifest.version)" }

  $fileName = "opal_$($manifest.version)_windows_$arch.tar.gz"
  $archive = Join-Path $tempDir $fileName
  Write-Host "Downloading Opal $($manifest.version) for Windows/$arch..."
  Get-ReleaseFile $fileName $archive
  $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($hash -ne $artifact.sha256.ToLowerInvariant()) { throw 'artifact checksum mismatch' }

  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  $tar = Get-Command tar.exe -ErrorAction SilentlyContinue
  if (-not $tar) { throw 'tar.exe is required to extract the release archive' }
  & $tar.Source -xzf $archive -C $InstallDir
  if ($LASTEXITCODE -ne 0) { throw 'failed to extract release archive' }
  $exe = Join-Path $InstallDir 'opal.exe'
  if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'release archive did not contain opal.exe' }

  if (-not $NoPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($userPath)) { $entries = $userPath -split ';' }
    if ($entries -notcontains $InstallDir) {
      $next = (@($entries | Where-Object { $_ -ne '' }) + $InstallDir) -join ';'
      [Environment]::SetEnvironmentVariable('Path', $next, 'User')
    }
    if (($env:Path -split ';') -notcontains $InstallDir) { $env:Path = "$InstallDir;$env:Path" }
  }

  $installArgs = @('install')
  if ($Yes) { $installArgs += '--yes' }
  if ($StaticOnly) { $installArgs += '--static-only' }
  if ($OpalArgs) { $installArgs += $OpalArgs }
  & $exe @installArgs
  exit $LASTEXITCODE
} catch {
  Write-Host "Opal installer: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
} finally {
  if (Test-Path -LiteralPath $tempDir) { Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
}
