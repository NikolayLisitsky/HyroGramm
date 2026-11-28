# Run with the patched server, in a second PowerShell window.
# Creates two fresh test accounts; does not print credentials or tokens.
param([switch]$TestExpiry)
$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8080'
function NewAccount {
    $login = 'lease_' + [guid]::NewGuid().ToString('N').Substring(0,12)
    $password = [guid]::NewGuid().ToString('N') + '_Pass9!'
    $json = @{login=$login;password=$password} | ConvertTo-Json -Compress
    $null = Invoke-RestMethod "$base/api/auth/register" -Method Post -ContentType 'application/json' -Body $json
    return $json
}
function Login($json) {
    Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body $json
}
function Auth($session) { @{Authorization="Bearer $($session.token)"} }
function ExpectStatus([int]$code, [scriptblock]$action) {
    try { & $action | Out-Null }
    catch {
        if ($null -ne $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq $code) { return }
        throw
    }
    throw "Expected HTTP $code, request succeeded"
}
function Logout($session) { $null = Invoke-RestMethod "$base/api/auth/logout" -Method Post -Headers (Auth $session) }
$a = NewAccount
$b = NewAccount
$sa = $null; $sb = $null; $next = $null
try {
    $sa = Login $a
    if ($sa.lease_seconds -ne 90) { throw 'Expected Stage 14 lease' }
    ExpectStatus 409 { Login $a }
    Write-Host 'Second login blocked: PASS' -ForegroundColor Green
    $sb = Login $b
    $null = Invoke-RestMethod "$base/api/auth/me" -Headers (Auth $sa)
    $null = Invoke-RestMethod "$base/api/auth/me" -Headers (Auth $sb)
    Write-Host 'Different accounts and original token still valid: PASS' -ForegroundColor Green
    Logout $sa
    ExpectStatus 401 { Invoke-RestMethod "$base/api/auth/me" -Headers (Auth $sa) }
    $next = Login $a
    Write-Host 'Logout releases account and revokes old token: PASS' -ForegroundColor Green
    if ($TestExpiry) {
        # Keep B alive while A loses its lease (simulated crashed client).
        for ($i=0; $i -lt 10; $i++) {
            Start-Sleep -Seconds 10
            $null = Invoke-RestMethod "$base/api/auth/me" -Headers (Auth $sb)
        }
        ExpectStatus 401 { Invoke-RestMethod "$base/api/auth/me" -Headers (Auth $next) }
        ExpectStatus 409 { Login $b }
        $next = Login $a
        Write-Host 'Expiry, heartbeat renewal and re-login: PASS' -ForegroundColor Green
    }
    Write-Host 'Stage 14 session smoke: ALL PASS' -ForegroundColor Green
} finally {
    foreach ($s in @($sa,$sb,$next)) {
        if ($null -ne $s) { try { Logout $s } catch {} }
    }
}
