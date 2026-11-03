# Run in PowerShell while HyroGrammServer.exe is running on 127.0.0.1:8080.
# Creates three disposable accounts and checks contact access controls.
# No passwords or bearer tokens are printed.
$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8080'
$headersJson = @{'Content-Type'='application/json'}

function JsonBody($value) { return ($value | ConvertTo-Json -Compress) }
function ExpectStatus([int]$expected, [scriptblock]$call) {
    try {
        & $call | Out-Null
    } catch {
        $response = $_.Exception.Response
        if ($null -ne $response -and [int]$response.StatusCode -eq $expected) { return }
        throw
    }
    throw "Expected HTTP $expected, but the operation succeeded"
}
function New-TestAccount([string]$prefix) {
    $login = $prefix + ([guid]::NewGuid().ToString('N').Substring(0, 12))
    $password = [guid]::NewGuid().ToString('N') + '_HyroTest9!'
    $body = JsonBody @{login=$login;password=$password}
    $registered = Invoke-RestMethod "$base/api/auth/register" -Method Post -Headers $headersJson -Body $body
    if ($registered.login -ne $login) { throw 'Registration failed' }
    $session = Invoke-RestMethod "$base/api/auth/login" -Method Post -Headers $headersJson -Body $body
    if (-not $session.token) { throw 'Login failed' }
    return @{ login=$login; id=$registered.id; headers=@{'Authorization'="Bearer $($session.token)"} }
}
function Post-Request($sender, [string]$targetLogin) {
    $h = @{'Authorization'=$sender.headers.Authorization; 'Content-Type'='application/json'}
    return Invoke-RestMethod "$base/api/contacts/requests" -Method Post -Headers $h -Body (JsonBody @{login=$targetLogin})
}

try {
    $alice = New-TestAccount 'hyroa_'
    $bob = New-TestAccount 'hyrob_'
    $charlie = New-TestAccount 'hyroc_'
    Write-Host '3 users registered and logged in: PASS' -ForegroundColor Green

    ExpectStatus 401 { Invoke-RestMethod "$base/api/contacts" }
    ExpectStatus 400 { Invoke-RestMethod "$base/api/users/search?prefix=A" -Headers $alice.headers }
    $found = Invoke-RestMethod "$base/api/users/search?prefix=$($bob.login)" -Headers $alice.headers
    if (@($found.users).Count -ne 1 -or $found.users[0].login -ne $bob.login) { throw 'Search failed' }
    Write-Host 'Authenticated search and input validation: PASS' -ForegroundColor Green

    $request = Post-Request $alice $bob.login
    if ($request.status -ne 'pending' -or -not $request.request_id) { throw 'Request creation failed' }
    $requestId = $request.request_id
    $aPending = Invoke-RestMethod "$base/api/contacts/requests" -Headers $alice.headers
    $bPending = Invoke-RestMethod "$base/api/contacts/requests" -Headers $bob.headers
    if (@($aPending.outgoing).Count -ne 1 -or @($bPending.incoming).Count -ne 1) { throw 'Pending visibility failed' }
    ExpectStatus 400 { Post-Request $alice $alice.login }
    ExpectStatus 409 { Post-Request $alice $bob.login }
    ExpectStatus 409 { Post-Request $bob $alice.login }
    ExpectStatus 404 { Invoke-RestMethod "$base/api/contacts/requests/$requestId/accept" -Method Post -Headers $alice.headers }
    ExpectStatus 404 { Invoke-RestMethod "$base/api/contacts/requests/$requestId/accept" -Method Post -Headers $charlie.headers }
    Write-Host 'Requests, duplicates, self-requests, access control: PASS' -ForegroundColor Green

    $accepted = Invoke-RestMethod "$base/api/contacts/requests/$requestId/accept" -Method Post -Headers $bob.headers
    if ($accepted.status -ne 'accepted') { throw 'Accept failed' }
    $aContacts = Invoke-RestMethod "$base/api/contacts" -Headers $alice.headers
    $bContacts = Invoke-RestMethod "$base/api/contacts" -Headers $bob.headers
    if (@($aContacts.contacts).Count -ne 1 -or $aContacts.contacts[0].login -ne $bob.login -or
        @($bContacts.contacts).Count -ne 1 -or $bContacts.contacts[0].login -ne $alice.login) {
        throw 'Contacts list failed'
    }
    ExpectStatus 409 { Post-Request $alice $bob.login }
    Write-Host 'Accept and bilateral contact list: PASS' -ForegroundColor Green

    $other = Post-Request $charlie $alice.login
    $rejected = Invoke-RestMethod "$base/api/contacts/requests/$($other.request_id)/reject" -Method Post -Headers $alice.headers
    if ($rejected.status -ne 'rejected') { throw 'Reject failed' }
    $pending = Invoke-RestMethod "$base/api/contacts/requests" -Headers $alice.headers
    if (@($pending.incoming).Count -ne 0) { throw 'Rejected request still visible' }
    Write-Host 'Reject: PASS' -ForegroundColor Green

    $deleted = Invoke-RestMethod "$base/api/contacts/$($bob.id)" -Method Delete -Headers $alice.headers
    if ($deleted.status -ne 'removed') { throw 'Remove failed' }
    $bContacts = Invoke-RestMethod "$base/api/contacts" -Headers $bob.headers
    if (@($bContacts.contacts).Count -ne 0) { throw 'Contact still visible after removal' }
    ExpectStatus 404 { Invoke-RestMethod "$base/api/contacts/$($bob.id)" -Method Delete -Headers $alice.headers }
    $again = Post-Request $alice $bob.login
    $cancelled = Invoke-RestMethod "$base/api/contacts/requests/$($again.request_id)" -Method Delete -Headers $alice.headers
    if ($cancelled.status -ne 'cancelled') { throw 'Cancel failed' }
    Write-Host 'Remove, re-request and cancel: PASS' -ForegroundColor Green
    Write-Host 'HyroGramm contacts smoke: ALL PASS' -ForegroundColor Green
} finally {
    Remove-Variable alice,bob,charlie,session,password,body -ErrorAction SilentlyContinue
}
