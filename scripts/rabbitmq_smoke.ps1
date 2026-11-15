# Stage 8 integration test: two authenticated users -> RabbitMQ -> recipient -> ACK.
# It deliberately transports random opaque bytes, not plaintext, and does not
# claim to prove end-to-end encryption. The real client will seal SecureMessage.
$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8080'
function Json($o) { return ($o | ConvertTo-Json -Compress -Depth 10) }
function Must([bool]$ok, [string]$message) { if (-not $ok) { throw $message } }
function ExpectStatus([int]$code, [scriptblock]$block) {
    try { & $block | Out-Null }
    catch {
        if ($null -ne $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq $code) { return }
        throw
    }
    throw "Expected HTTP $code"
}
function NewUser([string]$prefix) {
    $name = $prefix + [guid]::NewGuid().ToString('N').Substring(0,10)
    $password = [guid]::NewGuid().ToString('N') + '_HyroMQ!' 
    $body = Json @{login=$name;password=$password}
    $null = Invoke-RestMethod "$base/api/auth/register" -Method Post -ContentType 'application/json' -Body $body
    $session = Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body $body
    return @{name=$name;headers=@{Authorization="Bearer $($session.token)"}}
}
function Post($path, $who, $payload) {
    return Invoke-RestMethod "$base$path" -Method Post -Headers $who.headers -ContentType 'application/json' -Body (Json $payload)
}
function Get($path, $who) {
    return Invoke-RestMethod "$base$path" -Headers $who.headers
}
function WaitReady([scriptblock]$action, [string]$description) {
    for ($i = 0; $i -lt 50; $i++) {
        $result = & $action
        if ($result.status -eq 'broker_confirmed') { return $result }
        Start-Sleep -Milliseconds 150
    }
    throw "Queue initialization timeout: $description"
}

# For protocol tests only: simulate the two users' explicit confirmation via API.
# This does NOT prove they compared SAS; the GUI requires a separate voice/in-person check.
function ConfirmDhForTest($roomId, $firstUser, $secondUser) {
    $pubA = (& '.\build\hyro_room_public_keygen.exe').Trim()
    $pubB = (& '.\build\hyro_room_public_keygen.exe').Trim()
    Must ($LASTEXITCODE -eq 0 -and $pubA.Length -eq 768 -and $pubB.Length -eq 768) 'DH keygen failed'
    Post "/api/rooms/$roomId/dh/public-key" $firstUser @{public_key_hex=$pubA} | Out-Null
    Post "/api/rooms/$roomId/dh/public-key" $secondUser @{public_key_hex=$pubB} | Out-Null
    $epoch = (Get "/api/rooms/$roomId/session" $firstUser).session.epoch
    Must ((Get "/api/rooms/$roomId/session" $firstUser).session.both_keys_published) 'DH public keys not ready'
    return $epoch
}


$alice = NewUser 'mq_a_'
$bob = NewUser 'mq_b_'
$other = NewUser 'mq_o_'
Write-Host 'Three authenticated accounts: PASS' -ForegroundColor Green
$invite = Post '/api/contacts/requests' $alice @{login=$bob.name}
Post "/api/contacts/requests/$($invite.request_id)/accept" $bob @{} | Out-Null
$room = Post '/api/rooms' $alice @{contact_login=$bob.name;cipher='RC6';mode='CBC';padding='PKCS7'}
$id = $room.room_id
Post "/api/rooms/$id/join" $alice @{} | Out-Null
Post "/api/rooms/$id/join" $bob @{} | Out-Null
$epoch = ConfirmDhForTest $id $alice $bob
Write-Host 'Contact, room, both participants joined: PASS' -ForegroundColor Green



$packetId = [guid]::NewGuid().ToString()
$fragment = [byte[]](0,1,2,3,42,255,99,0,12)
$b64 = [Convert]::ToBase64String($fragment)
$body = @{packet_id=$packetId;epoch=$epoch;index=0;total=1;ciphertext_base64=$b64}
ExpectStatus 401 { Invoke-RestMethod "$base/api/rooms/$id/fragments" -Method Post -ContentType 'application/json' -Body (Json $body) }
ExpectStatus 404 { Post "/api/rooms/$id/fragments" $other $body }
ExpectStatus 400 { Post "/api/rooms/$id/fragments" $alice @{packet_id=$packetId;epoch=$epoch;index=2;total=1;ciphertext_base64=$b64} }
Write-Host 'Authorization and fragment validation: PASS' -ForegroundColor Green

$sent = WaitReady { Post "/api/rooms/$id/fragments" $alice $body } 'publisher'
Must ($sent.status -eq 'broker_confirmed') 'Publish did not submit to AMQP'
Write-Host 'Server producer accepted opaque ciphertext fragment: PASS' -ForegroundColor Green

$received = $null
for ($i = 0; $i -lt 60; $i++) {
    $data = Get "/api/rooms/$id/fragments" $bob
    if ($data.status -eq 'ok' -and @($data.fragments).Count -gt 0) {
        $received = @($data.fragments)[0]
        break
    }
    Start-Sleep -Milliseconds 150
}
Must ($null -ne $received) 'Recipient did not receive broker fragment'
Must ($received.packet_id -eq $packetId) 'Packet ID mismatch'
Must ($received.ciphertext_base64 -eq $b64) 'Bytes mismatch'
Must ($received.index -eq 0 -and $received.total -eq 1) 'Fragment metadata mismatch'
Write-Host 'Server consumer delivered exact opaque bytes: PASS' -ForegroundColor Green

ExpectStatus 404 { Post "/api/rooms/$id/fragments/$($received.receipt_id)/ack" $alice @{} }
$acked = Post "/api/rooms/$id/fragments/$($received.receipt_id)/ack" $bob @{}
Must ($acked.status -eq 'acknowledged') 'ACK rejected'
Start-Sleep -Milliseconds 150
$after = Get "/api/rooms/$id/fragments" $bob
Must ($after.status -eq 'ok' -and @($after.fragments).Count -eq 0) 'Fragment still present after ACK'
Write-Host 'Recipient-only ACK and removal from local consumer buffer: PASS' -ForegroundColor Green
Post "/api/rooms/$id/close" $alice @{} | Out-Null
Write-Host 'Room closed: PASS' -ForegroundColor Green
Write-Host 'HyroGramm RabbitMQ smoke: ALL PASS' -ForegroundColor Green
