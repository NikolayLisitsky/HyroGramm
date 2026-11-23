# Stage 12.4 integration test. Requires a running server and PostgreSQL (RabbitMQ optional).
# Uses disposable accounts so existing history is never modified.
$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8080'
function Json($data) { return ($data | ConvertTo-Json -Compress -Depth 8) }
function Must([bool]$ok, [string]$reason) { if (-not $ok) { throw $reason } }
function ExpectStatus([int]$code, [scriptblock]$call) {
    try { & $call | Out-Null }
    catch {
        if ($null -ne $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq $code) { return }
        throw
    }
    throw "Expected HTTP $code but API returned success"
}
function Account([string]$prefix) {
    $login = $prefix + ([guid]::NewGuid().ToString('N').Substring(0,12))
    $password = [guid]::NewGuid().ToString('N') + '_Restore9!'
    $body = Json @{login=$login;password=$password}
    $registered = Invoke-RestMethod "$base/api/auth/register" -Method Post -ContentType 'application/json' -Body $body
    $session = Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body $body
    Must ($session.token -and $registered.id) 'Could not create test account'
    return @{login=$login;id=$registered.id;headers=@{Authorization="Bearer $($session.token)"}}
}
function Post([string]$path, $user, $body) {
    return Invoke-RestMethod "$base$path" -Method Post -Headers $user.headers -ContentType 'application/json' -Body (Json $body)
}
function Get([string]$path, $user) { return Invoke-RestMethod "$base$path" -Headers $user.headers }
function ContainsRoom($collection, [string]$id, [bool]$active) {
    foreach ($room in @($collection.rooms)) {
        if ($room.room_id -eq $id) { return ($room.contact_active -eq $active) }
    }
    return $false
}

$health = Invoke-RestMethod "$base/health"
Must ($health.version -eq '0.7.2') 'Expected HyroGramm stage 13.5 server 0.7.2'
$a = Account 'resta_'
$b = Account 'restb_'
$invite = Post '/api/contacts/requests' $a @{login=$b.login}
Post "/api/contacts/requests/$($invite.request_id)/accept" $b @{} | Out-Null
$first = Post '/api/rooms' $a @{contact_login=$b.login; cipher='Camellia';mode='CTR';padding='PKCS7'}
$second = Post '/api/rooms' $b @{contact_login=$a.login; cipher='RC6';mode='CBC';padding='Zeros'}
$rooms = @($first.room_id, $second.room_id)
Must ($rooms[0] -and $rooms[1] -and $rooms[0] -ne $rooms[1]) 'Two rooms were not created'
foreach ($id in $rooms) {
    Must (ContainsRoom (Get '/api/rooms' $a) $id $true) 'Room initially inactive for A'
    Post "/api/rooms/$id/join" $a @{} | Out-Null
    Post "/api/rooms/$id/join" $b @{} | Out-Null
}
Write-Host 'Two old rooms and active contacts: PASS' -ForegroundColor Green

Invoke-RestMethod "$base/api/contacts/$($b.id)" -Method Delete -Headers $a.headers | Out-Null
foreach ($who in @($a, $b)) {
    $listing = Get '/api/rooms' $who
    foreach ($id in $rooms) {
        Must (ContainsRoom $listing $id $false) "Old room $id disappeared for $($who.login)"
        ExpectStatus 404 { Post "/api/rooms/$id/join" $who @{} }
        ExpectStatus 404 { Get "/api/rooms/$id/session" $who }
        ExpectStatus 404 { Get "/api/rooms/$id/fragments" $who }
    }
}
ExpectStatus 403 { Post '/api/rooms' $a @{contact_login=$b.login;cipher='RC6';mode='CTR';padding='PKCS7'} }
Write-Host 'Both users blocked, old rooms preserved: PASS' -ForegroundColor Green

foreach ($who in @($a, $b)) {
    $events = @( (Get '/api/contacts/events?after=0' $who).events )
    Must ($events.Count -eq 2) 'Acceptance and removal events must be visible to both users'
    Must ($events[0].action -eq 'accepted' -and $events[1].action -eq 'removed') 'Wrong contact event ordering'
    Must (@($events[0].room_ids).Count -eq 0) 'First acceptance must not appear in later-created rooms'
    Must ($events[1].actor_id -eq $a.id) 'Removal actor is incorrect'
    Must (@($events[1].room_ids).Count -eq 2) 'Event must target both existing rooms'
}
Write-Host 'Both users receive correct event metadata: PASS' -ForegroundColor Green

$again = Post '/api/contacts/requests' $a @{login=$b.login}
ExpectStatus 404 { Post "/api/rooms/$($rooms[0])/join" $a @{} }
Post "/api/contacts/requests/$($again.request_id)/accept" $b @{} | Out-Null
foreach ($who in @($a, $b)) {
    $listing = Get '/api/rooms' $who
    foreach ($id in $rooms) {
        Must (ContainsRoom $listing $id $true) 'Old room did not reactivate'
        $joined = Post "/api/rooms/$id/join" $who @{}
        Must ($joined.session.joined -eq $true) 'Could not rejoin old room'
    }
    $events = @( (Get '/api/contacts/events?after=0' $who).events )
    Must ($events.Count -eq 3 -and $events[2].action -eq 'accepted') 'New acceptance event missing'
}
Write-Host 'Re-acceptance reopens both SAME room IDs: PASS' -ForegroundColor Green
Write-Host 'HyroGramm stage 12.4 contact restore: ALL PASS' -ForegroundColor Green
