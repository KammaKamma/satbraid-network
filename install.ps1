# Installs the SatBraid programs for Windows (x64) from a GitHub release.
#
#   irm https://github.com/KammaKamma/satbraid-network/releases/download/v0.2.0/install.ps1 | iex
#
# What it does: downloads one archive and SHA256SUMS, refuses a mismatch, and copies the programs to
# %LOCALAPPDATA%\SatBraid\bin. It needs no administrator rights and starts nothing. It adds that
# folder to your user PATH only if SATBRAID_ADD_PATH is 1.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repo = 'KammaKamma/satbraid-network'
$version = if ($env:SATBRAID_VERSION) { $env:SATBRAID_VERSION } else { 'v0.2.0' }
$binDir = if ($env:SATBRAID_BIN_DIR) { $env:SATBRAID_BIN_DIR } else { Join-Path $env:LOCALAPPDATA 'SatBraid\bin' }
$name = 'satbraid-x86_64-pc-windows-msvc'
$base = "https://github.com/$repo/releases/download/$version"

$work = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Write-Host "Downloading $name ($version)"
    $zip = Join-Path $work "$name.zip"
    $sums = Join-Path $work 'SHA256SUMS'
    Invoke-WebRequest -UseBasicParsing "$base/$name.zip" -OutFile $zip
    Invoke-WebRequest -UseBasicParsing "$base/SHA256SUMS" -OutFile $sums

    $line = Get-Content $sums | Where-Object { ($_ -split '\s+')[1].TrimStart('*') -eq "$name.zip" }
    if (-not $line) { throw "SHA256SUMS does not list $name.zip" }
    $expected = ($line -split '\s+')[0]
    $actual = (Get-FileHash -Algorithm SHA256 $zip).Hash
    if ($expected -ne $actual) { throw "Checksum mismatch: expected $expected, got $actual" }
    Write-Host 'Checksum verified'

    Expand-Archive $zip -DestinationPath $work
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    Get-ChildItem (Join-Path $work $name) -Filter 'satbraid*.exe' | ForEach-Object {
        Copy-Item $_.FullName $binDir -Force
        Write-Host "  $(Join-Path $binDir $_.Name)"
    }
} finally {
    Remove-Item -Recurse -Force $work
}

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $binDir) {
    if ($env:SATBRAID_ADD_PATH -eq '1') {
        [Environment]::SetEnvironmentVariable('Path', "$userPath;$binDir", 'User')
        Write-Host "Added $binDir to your user PATH. Open a new terminal to use it."
    } else {
        Write-Host "Not on your PATH yet. For this terminal: `$env:Path += ';$binDir'"
    }
}
Write-Host "Done. Next: https://github.com/$repo/blob/main/AGENT_SETUP.md"
