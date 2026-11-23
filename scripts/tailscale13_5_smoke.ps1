# Run from the second PC after Tailscale is installed and HONOR server is running.
param([Parameter(Mandatory = $true)][string]$ServerIp)
$ErrorActionPreference = "Stop"
try {
    $addr = [System.Net.IPAddress]::Parse($ServerIp)
    if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "IPv4 is required"
    }
    $parts = $addr.GetAddressBytes()
    if ($parts[0] -ne 100 -or $parts[1] -lt 64 -or $parts[1] -gt 127) {
        throw "Not an address in Tailscale's 100.64.0.0/10 range"
    }
} catch {
    throw "Enter the numeric HONOR Tailscale IPv4 (100.64.0.0/10), not a hostname: $($_.Exception.Message)"
}

$ts = Join-Path $env:ProgramFiles "Tailscale\tailscale.exe"
if (-not (Test-Path -LiteralPath $ts)) { throw "Install Tailscale first ($ts)" }
Write-Host "[1/3] Tailscale connectivity"
& $ts ping --c 1 $ServerIp
if ($LASTEXITCODE -ne 0) { throw "Tailscale ping failed" }
Write-Host "[2/3] API TCP port 8080"
$port = Test-NetConnection -ComputerName $ServerIp -Port 8080 -WarningAction SilentlyContinue
if (-not $port.TcpTestSucceeded) { throw "TCP 8080 unavailable; check HYRO_API_BIND_IP and Windows Firewall" }
Write-Host "[3/3] HyroGramm HTTP health"
$health = Invoke-RestMethod -Uri ("http://{0}:8080/health" -f $ServerIp) -TimeoutSec 8
if ($health.status -ne "ok" -or $health.service -ne "HyroGrammServer") {
    throw "Unexpected response on port 8080"
}
Write-Host "HyroGramm server version $($health.version). Tailscale: ALL PASS"
