# HyroGramm 13.5 - package a standalone Windows client from MSYS2 UCRT64.
# Run this on the build computer (HONOR); PostgreSQL and RabbitMQ remain on HONOR.
param(
    [string]$ProjectRoot = "C:\HyroGramm",
    [string]$UcrtBin = "C:\msys64\ucrt64\bin"
)
$ErrorActionPreference = "Stop"
$exe = Join-Path $ProjectRoot "build\HyroGrammClient.exe"
if (-not (Test-Path -LiteralPath $exe)) {
    throw "Build the client before packaging: $exe"
}
if (-not (Test-Path -LiteralPath $UcrtBin)) {
    throw "MSYS2 UCRT64 binary folder not found: $UcrtBin"
}

$deploy = Get-ChildItem -LiteralPath $UcrtBin -Filter "windeployqt*.exe" -File |
    Select-Object -First 1
if (-not $deploy) {
    throw "windeployqt not found in $UcrtBin"
}

$outDir = Join-Path $ProjectRoot "dist\HyroGrammClient13_5"
if (Test-Path -LiteralPath $outDir) {
    Remove-Item -LiteralPath $outDir -Recurse -Force
}
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
Copy-Item -LiteralPath $exe -Destination $outDir -Force

Write-Host "Deploying Qt and its plugins..."
& $deploy.FullName --no-translations --compiler-runtime (Join-Path $outDir "HyroGrammClient.exe")
if ($LASTEXITCODE -ne 0) {
    throw "windeployqt failed with exit code $LASTEXITCODE"
}

# Ensure the SQLite driver is present to read/write local encrypted history.
$qsqlite = Join-Path $outDir "sqldrivers\qsqlite.dll"
if (-not (Test-Path -LiteralPath $qsqlite)) {
    $plugin = Get-ChildItem -LiteralPath (Split-Path $UcrtBin -Parent) -Filter "qsqlite.dll" -File -Recurse |
        Select-Object -First 1
    if (-not $plugin) { throw "Qt qsqlite.dll plugin not found" }
    New-Item -ItemType Directory -Path (Split-Path $qsqlite) -Force | Out-Null
    Copy-Item -LiteralPath $plugin.FullName -Destination $qsqlite -Force
}

# windeployqt on MSYS2 may miss transitive DLL dependencies of Qt and its plugins.
# Recursively inspect imported DLLs of *every* EXE/DLL in the distribution.
$objdump = @("objdump.exe", "x86_64-w64-mingw32-objdump.exe") |
    ForEach-Object { Join-Path $UcrtBin $_ } |
    Where-Object { Test-Path -LiteralPath $_ } |
    Select-Object -First 1
if (-not $objdump) {
    throw "objdump.exe not found in $UcrtBin. Install the MSYS2 UCRT64 binutils package."
}

$scanned = @{}
$added = New-Object System.Collections.Generic.List[string]
$scanPass = 0
while ($true) {
    $scanPass++
    if ($scanPass -gt 100) { throw "Unexpected dependency recursion in packaged DLLs" }
    $copiedThisPass = 0
    $binaries = Get-ChildItem -LiteralPath $outDir -Recurse -File |
        Where-Object { $_.Extension -in @(".exe", ".dll") }
    foreach ($binary in $binaries) {
        if ($scanned.ContainsKey($binary.FullName)) { continue }
        $scanned[$binary.FullName] = $true
        $imports = & $objdump -p $binary.FullName 2>$null
        foreach ($line in $imports) {
            if (-not ($line -match 'DLL Name:\s*(\S+)')) { continue }
            $dllName = $Matches[1].Trim()
            $dest = Join-Path $outDir $dllName
            if (Test-Path -LiteralPath $dest) { continue }
            $src = Join-Path $UcrtBin $dllName
            if (Test-Path -LiteralPath $src) {
                Copy-Item -LiteralPath $src -Destination $dest -Force
                $added.Add($dllName)
                $copiedThisPass++
            }
        }
    }
    if ($copiedThisPass -eq 0) { break }
}

# Sanity-check the concrete DLLs missing from the user's first Windows launch.
foreach ($name in @("libmd4c.dll", "libharfbuzz-0.dll", "libfreetype-6.dll", "libpng16-16.dll")) {
    if (-not (Test-Path -LiteralPath (Join-Path $outDir $name))) {
        throw "Required DLL not found in package: $name. Check $UcrtBin and MSYS2 packages."
    }
}

@'
@echo off
set /p HYRO_HOST=Enter HONOR Tailscale IPv4 (100.x.y.z):
set "HYRO_SERVER_URL=http://%HYRO_HOST%:8080"
cd /d "%~dp0"
start "" "HyroGrammClient.exe"
'@ | Set-Content -LiteralPath (Join-Path $outDir "Start-HyroGrammClient.cmd") -Encoding ASCII

@'
HyroGramm 13.5 - remote client package with Qt/MSYS2 runtime DLLs.
1. Install Tailscale on this Windows computer and join the same tailnet as HONOR.
2. Make sure the HyroGramm server is running on HONOR and bound to its Tailscale IP.
3. Run Start-HyroGrammClient.cmd and enter the HONOR Tailscale IPv4 (no port).
4. Sign in with an account different from the one on HONOR.
No PostgreSQL, RabbitMQ or MSYS2 installation is needed on the client PC.
The VPN protects the network link, but unauthenticated DH still requires caution.
'@ | Set-Content -LiteralPath (Join-Path $outDir "README_CLIENT.txt") -Encoding UTF8

$archive = Join-Path $ProjectRoot "dist\HyroGrammClient13_5.zip"
if (Test-Path -LiteralPath $archive) {
    Remove-Item -LiteralPath $archive -Force
}
Compress-Archive -LiteralPath $outDir -DestinationPath $archive -CompressionLevel Optimal
Write-Host "Added transitive MSYS2 DLLs: $($added.Count)" -ForegroundColor Green
Write-Host "Client package: $archive" -ForegroundColor Green
Write-Host "Copy the new ZIP to the second PC and fully extract it before launching."
