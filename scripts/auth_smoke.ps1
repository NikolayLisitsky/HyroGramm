# Run in a SECOND PowerShell terminal while HyroGrammServer.exe is running.
# This test doesn't print passwords or bearer tokens.
$base = 'http://127.0.0.1:8080'
$login = 'test_' + (Get-Random -Maximum 99999999).ToString('D8')
$password = [guid]::NewGuid().ToString() + '-Test9!'
$body = @{login=$login; password=$password} | ConvertTo-Json -Compress
$headers = @{ 'Content-Type' = 'application/json' }
try {
    $registered = Invoke-RestMethod "$base/api/auth/register" -Method Post -Headers $headers -Body $body
    if ($registered.login -ne $login) { throw 'Register failed' }
    Write-Host 'Register: PASS' -ForegroundColor Green
    $session = Invoke-RestMethod "$base/api/auth/login" -Method Post -Headers $headers -Body $body
    if (-not $session.token) { throw 'Login failed' }
    Write-Host 'Login: PASS' -ForegroundColor Green
    $auth = @{ 'Authorization' = "Bearer $($session.token)" }
    $me = Invoke-RestMethod "$base/api/auth/me" -Headers $auth
    if ($me.login -ne $login) { throw 'Me failed' }
    Write-Host 'Me: PASS' -ForegroundColor Green
    $null = Invoke-RestMethod "$base/api/auth/logout" -Method Post -Headers $auth
    Write-Host 'Logout: PASS' -ForegroundColor Green
    try {
        $null = Invoke-RestMethod "$base/api/auth/me" -Headers $auth
        throw 'Revoked token unexpectedly accepted'
    } catch {
        if ($_.Exception.Response.StatusCode.value__ -ne 401) { throw }
        Write-Host 'Revoked token rejected: PASS' -ForegroundColor Green
    }
} finally {
    Remove-Variable password,body,session,auth -ErrorAction SilentlyContinue
}
