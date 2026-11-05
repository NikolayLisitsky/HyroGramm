# Stage 11 regression: >32 unacknowledged fragments must all be retrievable
# BEFORE any ACK is sent. This checks RabbitMQ paging, not E2E crypto.
$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8080'
function Json($o) { return ($o | ConvertTo-Json -Compress -Depth 10) }
function Must([bool]$ok, [string]$message) { if (-not $ok) { throw $message } }
function NewUser([string]$prefix) {
    $name = $prefix + [guid]::NewGuid().ToString('N').Substring(0,10)
    $password = [guid]::NewGuid().ToString('N') + '_HyroMQ!'
    $body = Json @{login=$name;password=$password}
    $null = Invoke-RestMethod "$base/api/auth/register" -Method Post -ContentType 'application/json' -Body $body
    $session = Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body $body
    return @{name=$name;headers=@{Authorization="Bearer $($session.token)"}}
}
function Post($path,$who,$payload) {
    return Invoke-RestMethod "$base$path" -Method Post -Headers $who.headers -ContentType 'application/json' -Body (Json $payload)
}
function Get($path,$who) { return Invoke-RestMethod "$base$path" -Headers $who.headers }
function WaitReady([scriptblock]$action) {
    for ($i=0; $i -lt 60; $i++) {
        $result = & $action
        if ($result.status -ne 'queue_initializing') { return $result }
        Start-Sleep -Milliseconds 150
    }
    throw 'RabbitMQ queue not ready'
}

$alice = NewUser 'f_a_'
$bob = NewUser 'f_b_'
$invite = Post '/api/contacts/requests' $alice @{login=$bob.name}
Post "/api/contacts/requests/$($invite.request_id)/accept" $bob @{} | Out-Null
$room = Post '/api/rooms' $alice @{contact_login=$bob.name;cipher='Camellia';mode='CBC';padding='PKCS7'}
$id = $room.room_id
Post "/api/rooms/$id/join" $alice @{} | Out-Null
Post "/api/rooms/$id/join" $bob @{} | Out-Null
Write-Host 'Two users and a secret room: PASS' -ForegroundColor Green

$packet = [guid]::NewGuid().ToString()
$want = @{}
for ($idx = 0; $idx -lt 40; $idx++) {
    $bytes = [byte[]]::new(3072)
    for ($j = 0; $j -lt $bytes.Length; $j++) { $bytes[$j] = [byte](($j + $idx) % 256) }
    $wire = [Convert]::ToBase64String($bytes)
    $want[$idx] = $wire
    $fragment = @{packet_id=$packet;index=$idx;total=40;ciphertext_base64=$wire}
    $res = WaitReady { Post "/api/rooms/$id/fragments" $alice $fragment }
    Must ($res.status -eq 'submitted_to_transport') "Failed publish fragment $idx"
}
Write-Host 'All 40 fragments submitted without receiver ACK: PASS' -ForegroundColor Green

$seen = @{}
$receipts = @{}
for ($attempt = 0; $attempt -lt 80 -and $seen.Count -lt 40; $attempt++) {
    $res = Get "/api/rooms/$id/fragments" $bob
    if ($res.status -eq 'ok') {
        foreach ($item in @($res.fragments)) {
            if ($item.packet_id -ne $packet) { continue }
            $i = [int]$item.index
            Must ($item.total -eq 40 -and $want[$i] -eq $item.ciphertext_base64) "Fragment $i corrupted"
            $seen[$i] = $true
            $receipts[$i] = $item.receipt_id
        }
    }
    Start-Sleep -Milliseconds 150
}
Must ($seen.Count -eq 40) "Only $($seen.Count) of 40 fragments available before ACK"
Write-Host 'All 40 unique fragments fetched without ACK (no 16/32 deadlock): PASS' -ForegroundColor Green

for ($i = 0; $i -lt 40; $i++) {
    $ack = Post "/api/rooms/$id/fragments/$($receipts[$i])/ack" $bob @{}
    Must ($ack.status -eq 'acknowledged') "ACK $i failed"
}
Write-Host 'All 40 broker receipts ACKed: PASS' -ForegroundColor Green
Post "/api/rooms/$id/close" $alice @{} | Out-Null
Write-Host 'HyroGramm attachments transport smoke: ALL PASS' -ForegroundColor Green
