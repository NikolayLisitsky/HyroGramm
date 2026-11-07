> **Исторический документ:** начиная с этапа 12.3, libsodium и Argon2id удалены. См. `docs/24_stage12_3_no_external_crypto.md`.

# Stage 11 — encrypted file and image attachments

The patch extends the established Qt text messenger without changing the message
transport format or the cryptographic algorithms.

## New features

- **📎 Файл** button stages a file in the draft bar (filename and size, with an **Убрать** button). **No file is uploaded when selected**. Press **Отправить** to begin encryption and upload. Maximum file size: **50 MiB**
  in this prototype. Files exceeding the limit are rejected before reading.
- Files are serialized into an authenticated **binary, versioned attachment
  envelope** containing sanitized UTF-8 filename, MIME and file bytes.
- The attached draft keeps text in the editor but sends only the file on Send; the text remains to be sent separately (attachments do not currently support captions). The entire attachment envelope is encrypted by the existing
  `SecureMessage` (Camellia or RC6, selected mode/padding, HMAC, room context).
  The server and RabbitMQ see **only opaque ciphertext fragments**, not file
  names or plaintext.
- Each encrypted packet is split into **48 KiB** fragments. Each fragment has
  a packet UUID, index, count and Base64 ciphertext. The server API is unchanged.
- RabbitMQ consumer QoS is raised to 1536 and `pending()` rotates through
  unacknowledged fragments, instead of always returning the first 16. Otherwise
  file packets with more than 1024 chunks could never finish reassembly before ACK.
- Receiving clients reassemble all parts, authenticate HMAC, decrypt,
  validate the attachment metadata, and save the message and encrypted file
  bytes in a **single SQLite transaction** before ACK.
- Local SQLite encrypted history now has an `attachments` table. Each file is
  encrypted at rest with the existing account-specific `crypto_secretbox` key.
  Old text messages and databases remain compatible; schema is additive.
- Images supported by Qt codecs appear as **scaled previews** in the chat.
  Other files have a **Сохранить файл…** link. All files can be exported via
  the standard Save dialog. Export uses `QSaveFile` for atomic writes.
- `MainWindow` sends broker ACK requests sequentially to avoid flooding the
  server with hundreds of parallel HTTP calls.

## Build and checks (Windows, MSYS2 UCRT64)

Stop both graphical clients **and the server** before rebuilding. Back up your
existing project and SQLite files before applying the patch. Extract the patch
at `C:\HyroGramm`, preserving folder structure.

```powershell
cd C:\HyroGramm
$env:Path = 'C:\msys64\ucrt64\bin;' + $env:Path
cmake -S . -B build -G 'MinGW Makefiles' -DCMAKE_PREFIX_PATH='C:/msys64/ucrt64' -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Expected with Qt: **12/12** tests, including new `HyroAttachmentTest` (metadata,
Camellia/RC6 encrypted payload, HMAC rejection, >32 chunks, encrypted SQLite
persistence and duplicate checks). This is an *expected* result, not a test run
performed on the user's Windows machine.

Run PostgreSQL + RabbitMQ + the HyroGramm server as before. Optional server
transport regression in a separate PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\attachments_transport_smoke.ps1
```

For end-to-end UI acceptance, launch two clients, use a ready DH session, then:

1. Send a small PNG/JPEG; verify inline image preview on recipient.
2. Send PDF/ZIP; click **Сохранить файл…**, save in another directory and
   compare binary SHA-256 hashes to the original (`Get-FileHash`).
3. Attach a file without pressing Send: neither client should show it as sent. Press **Убрать** and confirm it is discarded. Attach again and explicitly press **Отправить**.
4. Send a **50 MiB** test file; verify more than 1024 fragments round-trip. This can take a long time and will temporarily block the UI until stage 12.
5. Switch rooms; confirm existing file entries and previews reappear.
6. Restart the clients and sign into the same accounts. Verify local file
   entries still appear and can still be exported from encrypted SQLite.
7. Verify that >50 MiB files are rejected and corrupt packet HMACs are not ACKed.

## Limitations — important for final project work

- This stage is synchronous for file read, encryption, decryption and SQLite
  writes. Large operations can briefly block the Qt UI; **multithreading,
  ProgressBar and cancellation are Stage 12**.
- The current 50 MiB cap requires significant memory because encoding, encryption, transport fragmentation, reassembly and SQLite encryption are in-memory. A machine may temporarily use several times the file size. Streaming very large
  files with per-chunk authenticated encryption requires a later redesign.
- RabbitMQ `publish()` is asynchronous and does **not** implement publisher
  confirms. Submission to transport is not proof that a file reached the peer.
- The recipient still needs the matching DH session key. **Lost keys after
  restart can make old queued ciphertext impossible to decrypt**. A local
  SQLite copy of an already received file remains available.
- The DH public key is still not identity-authenticated. The HTTP server binds
  to localhost without TLS. This is a course prototype, not a production
  secure messenger.
- The preview supports formats for which Qt image plugins are available.
  Unrecognized image formats remain downloadable as ordinary files.
