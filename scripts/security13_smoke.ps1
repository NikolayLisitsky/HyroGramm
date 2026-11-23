# Stage 13: DH key agreement (without mandatory identity confirmation),
# unauthorized access and stale epoch rejection. DH does not authenticate peers.
$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8080'
function Json($v) { $v | ConvertTo-Json -Compress -Depth 10 }
function Must([bool]$ok, [string]$reason) { if (-not $ok) { throw $reason } }
function ExpectStatus([int]$code, [scriptblock]$action) {
    try { & $action | Out-Null }
    catch {
        if ($null -ne $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq $code) { return }
        throw
    }
    throw "Expected HTTP $code, request succeeded"
}
function Account([string]$prefix) {
    $login = $prefix + [guid]::NewGuid().ToString('N').Substring(0,10)
    $password = [guid]::NewGuid().ToString('N') + '_SafePass!'
    $body = Json @{login=$login;password=$password}
    $null = Invoke-RestMethod "$base/api/auth/register" -Method Post -ContentType 'application/json' -Body $body
    $session = Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body $body
    return @{login=$login;headers=@{Authorization="Bearer $($session.token)"}}
}
function Post($path, $account, $body) {
    Invoke-RestMethod "$base$path" -Method Post -Headers $account.headers -ContentType 'application/json' -Body (Json $body)
}
function Get($path, $account) { Invoke-RestMethod "$base$path" -Headers $account.headers }

$health = Invoke-RestMethod "$base/health"
Must ($health.version -eq '0.7.2') 'Expected HyroGramm stage 13.5 server 0.7.2'
$a = Account 'sec_a_'
$b = Account 'sec_b_'
$outsider = Account 'sec_o_'
$req = Post '/api/contacts/requests' $a @{login=$b.login}
Post "/api/contacts/requests/$($req.request_id)/accept" $b @{} | Out-Null
$room = Post '/api/rooms' $a @{contact_login=$b.login;cipher='Camellia';mode='CTR';padding='PKCS7'}
$id = $room.room_id
Post "/api/rooms/$id/join" $a @{} | Out-Null
Post "/api/rooms/$id/join" $b @{} | Out-Null
ExpectStatus 404 { Get "/api/rooms/$id/session" $outsider }
ExpectStatus 401 { Invoke-RestMethod "$base/api/rooms/$id/session" }
Must (-not (Get "/api/rooms/$id/session" $a).session.both_keys_published) 'DH keys unexpectedly ready'
Write-Host 'Unauthorized session access blocked; DH waits for both keys: PASS' -ForegroundColor Green

$pubA = (& '.\build\hyro_room_public_keygen.exe').Trim()
$pubB = (& '.\build\hyro_room_public_keygen.exe').Trim()
Must ($LASTEXITCODE -eq 0 -and $pubA.Length -eq 768 -and $pubB.Length -eq 768 -and $pubA -ne $pubB) 'Invalid generated public DH keys'
Post "/api/rooms/$id/dh/public-key" $a @{public_key_hex=$pubA} | Out-Null
Must (-not (Get "/api/rooms/$id/session" $a).session.both_keys_published) 'Premature DH key readiness'
ExpectStatus 403 { Get "/api/rooms/$id/fragments" $a }
Post "/api/rooms/$id/dh/public-key" $b @{public_key_hex=$pubB} | Out-Null
$epoch = (Get "/api/rooms/$id/session" $a).session.epoch
$packetId = [guid]::NewGuid().ToString()
$b64 = [Convert]::ToBase64String([byte[]](1,2,3,4))
$fragment = @{packet_id=$packetId;epoch=$epoch;index=0;total=1;ciphertext_base64=$b64}
Must ((Get "/api/rooms/$id/session" $a).session.both_keys_published) 'DH keys should be ready automatically'
Must ((Get "/api/rooms/$id/session" $b).session.both_keys_published) 'DH peer not ready'
$fragmentList = Get "/api/rooms/$id/fragments" $a
Must ($fragmentList.status -eq 'ok' -or $fragmentList.status -eq 'queue_initializing') 'DH did not unlock receiving'
Write-Host 'DH key exchange unlocks transport without manual verification: PASS' -ForegroundColor Green

$stale = $fragment.Clone()
$stale.epoch = [guid]::NewGuid().ToString()
ExpectStatus 409 { Post "/api/rooms/$id/fragments" $a $stale }
Write-Host 'Stale epoch rejection: PASS' -ForegroundColor Green

# Explicit leave rotates epoch and invalidates old DH keys.
Post "/api/rooms/$id/leave" $b @{} | Out-Null
$next = (Get "/api/rooms/$id/session" $a).session
Must ($next.epoch -ne $epoch -and -not $next.both_keys_published) 'Leave must revoke DH epoch'
ExpectStatus 403 { Post "/api/rooms/$id/fragments" $a $fragment }
Post "/api/rooms/$id/close" $a @{} | Out-Null
Write-Host 'Session rotation invalidates keys and blocks stale sends: PASS' -ForegroundColor Green
Write-Host 'HyroGramm Stage 13 security smoke: ALL PASS' -ForegroundColor Green
