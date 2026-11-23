# Creates a self-contained Windows client ZIP for the second computer.
# Run on HONOR after a successful full Windows build.
param(
    [string]$ProjectRoot = "C:\HyroGramm",
    [string]$UcrtBin = "C:\msys64\ucrt64\bin"
)
$ErrorActionPreference = "Stop"
$exe = Join-Path $ProjectRoot "build\HyroGrammClient.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "Build HyroGrammClient.exe first: $exe" }
$deploy = Get-ChildItem -LiteralPath $UcrtBin -Filter "windeployqt*.exe" -File |
    Select-Object -First 1
if (-not $deploy) { throw "windeployqt not found under $UcrtBin" }

$outDir = Join-Path $ProjectRoot "dist\HyroGrammClient13_5"
if (Test-Path -LiteralPath $outDir) { Remove-Item -LiteralPath $outDir -Force -Recurse }
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
Copy-Item -LiteralPath $exe -Destination $outDir
Write-Host "Deploying Qt files with: $($deploy.FullName)"
& $deploy.FullName --no-translations --compiler-runtime (Join-Path $outDir "HyroGrammClient.exe")
if ($LASTEXITCODE -ne 0) { throw "windeployqt exited with code $LASTEXITCODE" }

# The MinGW compiler runtime may not be included by some windeployqt builds.
foreach ($dll in @("libgcc_s_seh-1.dll", "libstdc++-6.dll", "libwinpthread-1.dll")) {
    $src = Join-Path $UcrtBin $dll
    if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $outDir -Force }
}
# QSQLite is mandatory: local encrypted history must work on the remote client.
$qsqlite = Join-Path $outDir "sqldrivers\qsqlite.dll"
if (-not (Test-Path -LiteralPath $qsqlite)) {
    $plugin = Get-ChildItem -LiteralPath (Split-Path $UcrtBin -Parent) -Filter "qsqlite.dll" -File -Recurse |
        Select-Object -First 1
    if (-not $plugin) { throw "Qt QSQLITE plugin not found, cannot package a working client" }
    New-Item -ItemType Directory -Force -Path (Split-Path $qsqlite) | Out-Null
    Copy-Item -LiteralPath $plugin.FullName -Destination $qsqlite
}
@'
@echo off
set /p HYRO_HOST=Enter HONOR Tailscale IPv4 (100.x.y.z): 
set "HYRO_SERVER_URL=http://%HYRO_HOST%:8080"
cd /d "%~dp0"
start "" "HyroGrammClient.exe"
'@ | Set-Content -LiteralPath (Join-Path $outDir "Start-HyroGrammClient.cmd") -Encoding ASCII
@'
HyroGramm 13.5 - Remote client

1. Install and connect Tailscale on this computer.
2. Connect the computer to the same tailnet as HONOR.
3. On HONOR, start HyroGrammServer with HYRO_API_BIND_IP set to HONOR's Tailscale IPv4.
4. Double-click Start-HyroGrammClient.cmd, enter HONOR's Tailscale IPv4 only (no port).
5. Use a DIFFERENT HyroGramm account from the account used on HONOR.

This client contains no PostgreSQL or RabbitMQ server; it talks to the REST API
on HONOR through the Tailscale VPN. No port forwarding is required.
IMPORTANT: The current automatic DH exchange does not authenticate peers.
Check the DH fingerprint outside HyroGramm for MITM protection.
'@ | Set-Content -LiteralPath (Join-Path $outDir "README_CLIENT.txt") -Encoding UTF8

$archive = Join-Path $ProjectRoot "dist\HyroGrammClient13_5.zip"
if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
Compress-Archive -LiteralPath $outDir -DestinationPath $archive -CompressionLevel Optimal
Write-Host "Client distribution: $archive"
Write-Host "Test this distribution on the second PC before submitting it."
