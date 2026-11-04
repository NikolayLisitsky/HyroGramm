# Integration regression for stage 9.1. Run after starting rebuilt server.
# Requires C:\HyroGramm\build\hyro_room_public_keygen.exe
$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8080'
function Json($v) { return ($v | ConvertTo-Json -Compress) }
function Must([bool]$ok, [string]$message) { if (-not $ok) { throw $message } }
function ExpectStatus([int]$code, [scriptblock]$action) {
    try { & $action | Out-Null }
    catch {
        if ($null -ne $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq $code) { return }
        throw
    }
    throw "Expected HTTP $code, but request succeeded"
}
function New-Account([string]$prefix) {
    $login = $prefix + [guid]::NewGuid().ToString('N').Substring(0,12)
    $pass = [guid]::NewGuid().ToString('N') + '_RoomLifecycle!'
    $body = Json @{ login=$login; password=$pass }
    Invoke-RestMethod "$base/api/auth/register" -Method Post -ContentType 'application/json' -Body $body | Out-Null
    $auth = Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body $body
    return @{ login=$login; headers=@{ Authorization="Bearer $($auth.token)" } }
}
function Post($path, $user, $data) {
    return Invoke-RestMethod "$base$path" -Method Post -Headers $user.headers -ContentType 'application/json' -Body (Json $data)
}
function Get($path, $user) {
    return Invoke-RestMethod "$base$path" -Method Get -Headers $user.headers
}
function Pub() {
    $key = (& '.\build\hyro_room_public_keygen.exe').Trim()
    Must ($LASTEXITCODE -eq 0 -and $key.Length -eq 768) 'Cannot generate DH public key'
    return $key
}

$a = New-Account 'hylca_'
$b = New-Account 'hylcb_'
$invite = Post '/api/contacts/requests' $a @{login=$b.login}
Post "/api/contacts/requests/$($invite.request_id)/accept" $b @{} | Out-Null
Write-Host 'Accepted contacts: PASS' -ForegroundColor Green

$roomA = Post '/api/rooms' $a @{contact_login=$b.login;cipher='Camellia';mode='CBC';padding='PKCS7'}
$roomB = Post '/api/rooms' $b @{contact_login=$a.login;cipher='RC6';mode='PCBC';padding='Zeros'}
$idA = $roomA.room_id
$idB = $roomB.room_id
Must ($idA -ne $idB -and $idA -and $idB) 'Rooms should have distinct identifiers'
$roomsA = Get '/api/rooms' $a
$roomsB = Get '/api/rooms' $b
Must (@($roomsA.rooms).Count -eq 2 -and @($roomsB.rooms).Count -eq 2) 'Both rooms must be visible to both participants'
Write-Host 'Two simultaneous independent rooms between same contacts: PASS' -ForegroundColor Green

foreach ($id in @($idA, $idB)) {
    Post "/api/rooms/$id/join" $a @{} | Out-Null
    Post "/api/rooms/$id/join" $b @{} | Out-Null
    Post "/api/rooms/$id/dh/public-key" $a @{public_key_hex=(Pub)} | Out-Null
    Post "/api/rooms/$id/dh/public-key" $b @{public_key_hex=(Pub)} | Out-Null
    $sa = (Get "/api/rooms/$id/session" $a).session
    $sb = (Get "/api/rooms/$id/session" $b).session
    Must ($sa.both_keys_published -and $sb.both_keys_published) "DH relay not ready in room $id"
}
$oldA = (Get "/api/rooms/$idA/session" $a).session.epoch
$oldB = (Get "/api/rooms/$idB/session" $a).session.epoch
Write-Host 'Independent public-key sessions: PASS' -ForegroundColor Green

Post "/api/rooms/$idA/leave" $b @{} | Out-Null
$statusA = (Get "/api/rooms/$idA/session" $a).session
$statusB = (Get "/api/rooms/$idB/session" $a).session
Must ($statusA.epoch -ne $oldA -and -not $statusA.both_keys_published) 'Leave must rotate only room A'
Must ($statusB.epoch -eq $oldB -and $statusB.both_keys_published) 'Room B must remain unaffected'
Write-Host 'Leave invalidates DH keys in one room only: PASS' -ForegroundColor Green

# The remaining member must republish a fresh key after noticing the epoch.
Post "/api/rooms/$idA/dh/public-key" $a @{public_key_hex=(Pub)} | Out-Null
$joinedAgain = Post "/api/rooms/$idA/join" $b @{}
Must ($joinedAgain.session.joined -eq $true) 'Rejoining member was not accepted'
Post "/api/rooms/$idA/dh/public-key" $b @{public_key_hex=(Pub)} | Out-Null
$again = (Get "/api/rooms/$idA/session" $a).session
Must ($again.both_keys_published -and $again.epoch -eq $statusA.epoch) 'New exchange did not complete'
Write-Host 'Rejoin and new DH exchange: PASS' -ForegroundColor Green

Post "/api/rooms/$idA/close" $a @{} | Out-Null
ExpectStatus 404 { Get "/api/rooms/$idA" $b }
$stillOpen = Get "/api/rooms/$idB" $b
Must ($stillOpen.room_id -eq $idB) 'Closing room A must not close room B'
Write-Host 'Closing one room preserves the other: PASS' -ForegroundColor Green

$accountB = Get '/api/auth/me' $b
Invoke-RestMethod "$base/api/contacts/$($accountB.id)" -Method Delete -Headers $a.headers | Out-Null
ExpectStatus 404 { Get "/api/rooms/$idB" $a }
Write-Host 'Contact deletion closes remaining rooms: PASS' -ForegroundColor Green
Write-Host 'HyroGramm room lifecycle smoke: ALL PASS' -ForegroundColor Green
