> **Исторический документ:** начиная с этапа 12.3, libsodium и Argon2id удалены. См. `docs/24_stage12_3_no_external_crypto.md`.

# Stage 12 — Background attachment processing, progress and cancellation

## UI and worker model

- File selection is **only staging**. A selected file and optional text caption are
  transmitted as one authenticated attachment **only when Send is pressed**.
- `QtConcurrent::run` + `QPromise` + `QFutureWatcher` move file reading,
  attachment encoding, Camellia/RC6 encryption, fragmentation, HMAC verification,
  decryption and attachment decoding out of the Qt GUI thread.
- An immutable snapshot of the selected room's DH-derived key/context is captured
  before dispatch. Background threads never read or mutate `MainWindow`, `ChatCrypto`
  session state, `QNetworkAccessManager` or the SQLite connection.
- The GUI exposes **two separate progress bars** (send and receive) and cancellation
  buttons. Outgoing preparation shows file-read/crypto/fragmentation progress;
  outgoing network progress counts fragments accepted by the server. Incoming
  progress shows received fragments and decryption progress.
- The symmetric cipher checks a cooperative cancellation callback at least once
  every 4096 16-byte blocks (~64 KiB), for all seven modes. Encryption with a
  progress callback processes ECB/CTR/CBC-decrypt serially within the worker,
  prioritizing responsiveness/cancellation over peak throughput.
- The authenticated-packet limit is raised to 51 MiB, enough for the existing
  **50 MiB file + 128 KiB UTF-8 caption + envelope**. This fixes an inherited
  16 MiB `SecureMessage` limit inconsistent with Stage 11's file-size setting.

## Cancellation semantics

- **Before upload:** cancellation aborts the worker at its next checkpoint.
  No encrypted fragment has been sent or stored in SQLite.
- **During upload:** stop scheduling further fragment requests. A currently
  in-flight HTTP request can still reach the server; *already submitted
  fragments cannot be recalled*. No outgoing message is marked complete or
  stored locally. The previously attached file and caption remain in the draft.
  RabbitMQ may retain orphan fragments. A later broker-lifecycle/packet-expiry
  mechanism should be added before production use.
- **During receipt/decryption:** cancellation pauses the current packet with
  its existing fragments in memory; it is **not ACKed or written to SQLite**.
  Click **Resume receipt** to continue. Switching rooms or logging out also
  invalidates outstanding worker replies; the broker retains unacknowledged
  fragments for redelivery (subject to broker policies).
- **Generation guards** prevent callbacks of cancelled/stale outbound HTTP
  operations from continuing a new send.
- **ACK remains ordered after successful HMAC authentication and durable
  encrypted local-history storage.**

## Existing limitations

- `LocalHistoryStore::saveAttachment` still runs on the GUI thread after
  decryption; writing/secretbox-encrypting a 50 MiB object may briefly pause
  drawing. A thread-local SQL connection/streaming storage redesign is needed
  for truly smooth, bounded-memory handling of large files.
- File content and the assembled encrypted packet are still buffered in memory.
  A 50 MiB attachment may temporarily consume several times that amount.
- Network submission is not an end-to-end delivery receipt; RabbitMQ publish
  confirms and packet expiry/retraction are Stage 13 reliability hardening.
- Transport over the public internet remains out of scope until DH identities
  are authenticated and a secure network tunnel is configured in Stage 13.

## Build and test on Windows / MSYS2 UCRT64

Close **both clients and the server** before building. Back up the project and
`%LOCALAPPDATA%\HyroGramm\HyroGramm\history_*.sqlite` first.
Unpack the incremental ZIP into `C:\HyroGramm` (preserve directory structure).

```powershell
cd C:\HyroGramm
$env:Path = 'C:\msys64\ucrt64\bin;' + $env:Path
cmake -S . -B build -G 'MinGW Makefiles' -DCMAKE_PREFIX_PATH='C:/msys64/ucrt64' -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Expected with Qt, libsodium, PostgreSQL, AMQP-CPP installed: **12/12 tests**.
`HyroSecureMessageTest` now tests monotonic progress and cancellation in CBC,
CTR, CFB, and RandomDelta. `HyroAttachmentTest` tests detached-session
crypto and cancellation. This environment has no Qt, so Windows UI/tests
must be verified on the user's machine.

## Manual acceptance

1. Two clients join a ready room; send text alone (regression).
2. Stage a PNG, type a caption, send; verify **one entry** with image and
   caption on both clients and after restart.
3. Stage a 10–50 MiB ZIP and click Send. Confirm the GUI stays responsive
   while preparation/crypto/send progress advances. Receiver should show
   receive/reassembly/decrypt progress. Compare source and export SHA-256.
4. Stage a file and cancel **during preparation**. No message appears on the
   other client; the file remains attached until explicitly removed.
5. Cancel **during transfer**. Progress stops, the sender does not claim
   delivery, and the recipient does not store a partial attachment.
6. Cancel **during receipt/decryption**; no ACK or incomplete SQLite entry.
   Click Resume; verify a complete, authenticated file arrives.
7. Switch rooms/logout while background work is running; no stale completion
   should repopulate the UI after login or room changes.
8. Repeat tests for RC6 and Camellia with at least CBC and CTR modes.
