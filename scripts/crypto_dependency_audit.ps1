# Source-level banned-crypto dependency audit. Does not certify absence of
# all vulnerabilities; run alongside the known-answer tests and code review.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$files = Get-ChildItem -Path (Join-Path $root 'client'),(Join-Path $root 'server'),(Join-Path $root 'crypto') `
    -Recurse -File | Where-Object { $_.Extension -in '.h', '.hpp', '.cpp', '.cc' }
$patterns = @('sodium.h', 'crypto_secretbox', 'crypto_pwhash', 'QCryptographicHash', 'openssl/', 'EVP_Encrypt', 'EVP_Decrypt', 'CryptoPP::', 'botan/', 'mbedtls/')
$matches = $files | Select-String -SimpleMatch -Pattern $patterns
if ($matches) {
    $matches | Format-Table Path, LineNumber, Line -Wrap
    throw 'Banned external crypto primitive detected in sources'
}
$cmake = Get-Content (Join-Path $root 'CMakeLists.txt') -Raw
if ($cmake -match 'find_package\((?i:OpenSSL|sodium|Botan|CryptoPP|mbedtls)' -or
    $cmake -match '(?i:target_link_libraries.*?)\b(sodium|crypto\+\+|openssl|botan|mbedtls)\b') {
    throw 'External crypto library found in CMakeLists.txt'
}
Write-Host 'No banned crypto dependencies in production code: PASS' -ForegroundColor Green
Write-Host 'Boost.Multiprecision is used for big-integer arithmetic; OS CSPRNG is retained.'
