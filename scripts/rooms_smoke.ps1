# Exercise stage-7 room REST API while HyroGrammServer.exe runs on localhost:8080.
# The tool prints ONLY ephemeral public DH values; no private key or bearer token is logged.
$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8080'

function Json($v) { return ($v | ConvertTo-Json -Compress) }
function Check([bool]$ok, [string]$message) { if (-not $ok) { throw $message } }
function ExpectStatus([int]$code, [scriptblock]$action) {
    try { & $action | Out-Null }
    catch {
        if ($null -ne $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq $code) { return }
        throw
    }
    throw "Expected HTTP $code but the operation succeeded"
}
function New-Account([string]$prefix) {
    $name = $prefix + ([guid]::NewGuid().ToString('N').Substring(0,12))
    $pass = ([guid]::NewGuid().ToString('N') + '_HyroRoom9!')
    $payload = Json @{login=$name; password=$pass}
    $created = Invoke-RestMethod "$base/api/auth/register" -Method Post -ContentType 'application/json' -Body $payload
    $session = Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body $payload
    return @{login=$name;id=$created.id;headers=@{Authorization="Bearer $($session.token)"}}
}
function Post($path, $account, $payload) {
    return Invoke-RestMethod "$base$path" -Method Post -Headers $account.headers -ContentType 'application/json' -Body (Json $payload)
}

$alice = New-Account 'hyroa_'
$bob = New-Account 'hyrob_'
$outsider = New-Account 'hyroc_'
Write-Host 'Three accounts and auth tokens: PASS' -ForegroundColor Green

$invite = Post '/api/contacts/requests' $alice @{login=$bob.login}
$accepted = Post "/api/contacts/requests/$($invite.request_id)/accept" $bob @{}
Check ($accepted.status -eq 'accepted') 'Contact not accepted'
Write-Host 'Accepted contact prerequisite: PASS' -ForegroundColor Green

$options = @{contact_login=$bob.login;cipher='Camellia';mode='CBC';padding='PKCS7'}
ExpectStatus 401 { Invoke-RestMethod "$base/api/rooms" -Method Post -ContentType 'application/json' -Body (Json $options) }
ExpectStatus 403 { Post '/api/rooms' $outsider $options }
ExpectStatus 400 { Post '/api/rooms' $alice @{contact_login=$bob.login;cipher='DES';mode='CBC';padding='PKCS7'} }
$room = Post '/api/rooms' $alice $options
$id = $room.room_id
Check ($id -and $room.cipher -eq 'Camellia') 'Room creation failed'
$second = Post '/api/rooms' $bob @{contact_login=$alice.login;cipher='RC6';mode='CTR';padding='Zeros'}
Check ($second.room_id -ne $id) 'Separate room IDs expected for same contact pair'
ExpectStatus 404 { Invoke-RestMethod "$base/api/rooms/$id" -Headers $outsider.headers }
$inAlice = Invoke-RestMethod "$base/api/rooms" -Headers $alice.headers
$inBob = Invoke-RestMethod "$base/api/rooms" -Headers $bob.headers
Check ((@($inAlice.rooms).Count -eq 2) -and (@($inBob.rooms).Count -eq 2)) 'Bilateral multi-room listing failed'
Write-Host 'Room creation, multi-room visibility, access control: PASS' -ForegroundColor Green

ExpectStatus 409 { Post "/api/rooms/$id/dh/public-key" $alice @{public_key_hex=('00' * 384)} }
Post "/api/rooms/$id/join" $alice @{} | Out-Null
$waiting = Invoke-RestMethod "$base/api/rooms/$id/dh/peer-key" -Headers $alice.headers
Check ($waiting.status -eq 'waiting_for_peer') 'Waiting state incorrect'
$pubA = (& '.\build\hyro_room_public_keygen.exe').Trim()
$pubB = (& '.\build\hyro_room_public_keygen.exe').Trim()
Check ($LASTEXITCODE -eq 0 -and $pubA.Length -eq 768 -and $pubB.Length -eq 768 -and $pubA -ne $pubB) 'DH keygen failed'
ExpectStatus 400 { Post "/api/rooms/$id/dh/public-key" $alice @{public_key_hex=('00' * 384)} }
Post "/api/rooms/$id/dh/public-key" $alice @{public_key_hex=$pubA} | Out-Null
ExpectStatus 409 { Post "/api/rooms/$id/dh/public-key" $alice @{public_key_hex=$pubA} }
Post "/api/rooms/$id/join" $bob @{} | Out-Null
Post "/api/rooms/$id/dh/public-key" $bob @{public_key_hex=$pubB} | Out-Null
$seenA = Invoke-RestMethod "$base/api/rooms/$id/dh/peer-key" -Headers $alice.headers
$seenB = Invoke-RestMethod "$base/api/rooms/$id/dh/peer-key" -Headers $bob.headers
Check ($seenA.public_key_hex -eq $pubB) 'Alice received wrong DH key'
Check ($seenB.public_key_hex -eq $pubA) 'Bob received wrong DH key'
Check ($seenA.key_context -eq $seenB.key_context) 'Room contexts are not equal'
Write-Host 'DH public-key relay and shared context: PASS' -ForegroundColor Green

$beforeEpoch = (Invoke-RestMethod "$base/api/rooms/$id/session" -Headers $alice.headers).session.epoch
Post "/api/rooms/$id/leave" $bob @{} | Out-Null
$afterEpoch = (Invoke-RestMethod "$base/api/rooms/$id/session" -Headers $alice.headers).session.epoch
Check ($beforeEpoch -ne $afterEpoch) 'DH session epoch must advance after leave'
$reset = Invoke-RestMethod "$base/api/rooms/$id/dh/peer-key" -Headers $alice.headers
Check ($reset.status -eq 'waiting_for_peer') 'Keys must be reset on leave'
Post "/api/rooms/$id/close" $alice @{} | Out-Null
ExpectStatus 404 { Invoke-RestMethod "$base/api/rooms/$id" -Headers $alice.headers }
$otherOpen = Invoke-RestMethod "$base/api/rooms/$($second.room_id)" -Headers $alice.headers
Check ($otherOpen.room_id -eq $second.room_id) 'Closing room 1 must not close room 2'
Write-Host 'Leave resets DH keys, close removes room access: PASS' -ForegroundColor Green

# Verify removing a contact blocks its active rooms without deleting metadata.
$newRoom = Post '/api/rooms' $bob @{contact_login=$alice.login;cipher='RC6';mode='CTR';padding='Zeros'}
Invoke-RestMethod "$base/api/contacts/$($bob.id)" -Method Delete -Headers $alice.headers | Out-Null
ExpectStatus 404 { Invoke-RestMethod "$base/api/rooms/$($newRoom.room_id)" -Headers $bob.headers }
ExpectStatus 404 { Invoke-RestMethod "$base/api/rooms/$($second.room_id)" -Headers $bob.headers }
Write-Host 'Contact deletion blocks its room: PASS' -ForegroundColor Green
Write-Host 'HyroGramm rooms smoke: ALL PASS' -ForegroundColor Green
