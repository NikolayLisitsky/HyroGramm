# Stage 13 regression: recipient may hide chat after DH key agreement.
# Synthetic opaque bytes verify the queue; Qt integration verifies actual E2EE.
$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8080'
function Json($o) { $o | ConvertTo-Json -Compress -Depth 8 }
function Must([bool]$ok, [string]$reason) { if (-not $ok) { throw $reason } }
function NewUser([string]$prefix) {
    $name = $prefix + [guid]::NewGuid().ToString('N').Substring(0, 10)
    $password = [guid]::NewGuid().ToString('N') + 'HyroMQ!'
    $body = Json @{login=$name;password=$password}
    $null = Invoke-RestMethod "$base/api/auth/register" -Method Post -ContentType 'application/json' -Body $body
    $r = Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body $body
    return @{name=$name;headers=@{Authorization="Bearer $($r.token)"}}
}
function Post($path, $who, $payload) {
    Invoke-RestMethod "$base$path" -Method Post -Headers $who.headers -ContentType 'application/json' -Body (Json $payload)
}
function Get($path, $who) { Invoke-RestMethod "$base$path" -Headers $who.headers }
function WaitReady([scriptblock]$f) {
    for ($i=0; $i -lt 60; $i++) {
        $r = & $f
        if ($r.status -eq 'broker_confirmed') { return $r }
        Start-Sleep -Milliseconds 150
    }
    throw 'Queue initialization timeout'
}
$a = NewUser 'async_a_'
$b = NewUser 'async_b_'
$invite = Post '/api/contacts/requests' $a @{login=$b.name}
Post "/api/contacts/requests/$($invite.request_id)/accept" $b @{} | Out-Null
$room = Post '/api/rooms' $a @{contact_login=$b.name;cipher='RC6';mode='CBC';padding='PKCS7'}
$id = $room.room_id
Post "/api/rooms/$id/join" $a @{} | Out-Null
# Both peers must publish DH public keys; the recipient may then hide
# the room while remaining JOINED. A never-joined/offline peer cannot be sent
# new encrypted messages in this secure-epoch protocol.
Post "/api/rooms/$id/join" $b @{} | Out-Null
$pubA = (& '.\build\hyro_room_public_keygen.exe').Trim()
$pubB = (& '.\build\hyro_room_public_keygen.exe').Trim()
Must ($pubA.Length -eq 768 -and $pubB.Length -eq 768) 'DH public key generation failed'
Post "/api/rooms/$id/dh/public-key" $a @{public_key_hex=$pubA} | Out-Null
Post "/api/rooms/$id/dh/public-key" $b @{public_key_hex=$pubB} | Out-Null
$epoch = (Get "/api/rooms/$id/session" $a).session.epoch
Must ((Get "/api/rooms/$id/session" $a).session.both_keys_published) 'DH keys are not ready'
Write-Host 'Both DH public keys ready; recipient can leave chat hidden: PASS' -ForegroundColor Green

$packet = [byte[]](0, 11, 22, 33, 44, 0, 255, 19)
$b64 = [Convert]::ToBase64String($packet)
$packetId = [guid]::NewGuid().ToString()
$body = @{packet_id=$packetId;epoch=$epoch;index=0;total=1;ciphertext_base64=$b64}
$submitted = WaitReady { Post "/api/rooms/$id/fragments" $a $body }
Must ($submitted.status -eq 'broker_confirmed') 'Sender failed while recipient chat hidden'
Write-Host 'Sender submitted while recipient chat hidden: PASS' -ForegroundColor Green
Start-Sleep -Milliseconds 300
$delivered = $null
$lastStatus = "not_requested"
$lastCount = 0
$seenPackets = @()
for ($i=0; $i -lt 70; $i++) {
    $r = Get "/api/rooms/$id/fragments" $b
    $lastStatus = $r.status
    $lastCount = @($r.fragments).Count
    $seenPackets = @($r.fragments | ForEach-Object { $_.packet_id })
    # PowerShell can unwrap a one-element pipeline result into a scalar.
    # Inspect each returned fragment directly instead of checking $found.Count.
    foreach ($fragment in @($r.fragments)) {
        $receivedId = [string]$fragment.packet_id
        if ([string]::Equals($receivedId.Trim(), $packetId,
                [System.StringComparison]::OrdinalIgnoreCase)) {
            $delivered = $fragment
            break
        }
    }
    if ($null -ne $delivered) { break }
    Start-Sleep -Milliseconds 150
}
if ($null -eq $delivered) {
    Write-Host "Delivery diagnostics: status=$lastStatus; count=$lastCount; expected_packet=$packetId; seen_packets=$($seenPackets -join ',')" -ForegroundColor Yellow
    throw 'Recipient could not fetch queued fragment; check RabbitMQ connection and server log'
}
Must ($delivered.ciphertext_base64 -eq $b64) 'Queued ciphertext bytes changed'
Write-Host 'Hidden recipient received identical bytes: PASS' -ForegroundColor Green
$ack = Post "/api/rooms/$id/fragments/$($delivered.receipt_id)/ack" $b @{}
Must ($ack.status -eq 'acknowledged') 'ACK failed'
Post "/api/rooms/$id/close" $a @{} | Out-Null
Write-Host 'ACK and room close: PASS' -ForegroundColor Green
Write-Host 'HyroGramm background delivery smoke: ALL PASS' -ForegroundColor Green
