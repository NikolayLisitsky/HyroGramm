# Stage 10 — encrypted SQLite local history

## Changes

- The Qt client saves text messages for the authenticated account and room in a local SQLite file.
- The database filename is derived from the server-side numeric account ID (`history_<id>.sqlite`), under `QStandardPaths::AppLocalDataLocation`.
- Each row's message content (author, text, time, outgoing flag, room and packet IDs) is encrypted and authenticated with the project’s own `SecureMessage` using Camellia-CTR + HMAC-SHA256, random salt and nonce per record. Room ID and message ID remain unencrypted SQL index fields to support lookups and deduplication.
- A 256-bit encryption key is derived from the *account password* with the project’s own PBKDF2-HMAC-SHA256 (150000 iterations, independent 16-byte random per-account DB salt). Neither the account password nor the derived key is written to SQLite.
- Opening an existing local history file with a wrong password or damaged verifier fails closed; the app does not silently replace the file.
- Messages are restored after logging back into the same account with the same password, including after closing and reopening the program.
- Incoming messages are saved **before** RabbitMQ ACK. A repeated packet ID is checked against the existing encrypted local message and is not duplicated in the UI.
- A room's local history is not erased when its Qt view is hidden, when a client leaves, or when the server room is closed. Closed rooms are no longer in the active room list, so archived messages are not yet viewable in the UI; they remain in the SQLite file.
- An explicit **Disconnect from room (do not close)** command is available by right-clicking a room in the sidebar. Clicking the room again reconnects and starts/reuses an appropriate DH exchange. It does not delete local history.

## Safety boundaries

- Only *already decrypted* text messages are saved. **DH/session keys are not persisted**. The key for SQLite encryption is unrelated to the transient DH encryption key used on the wire. This prevents an unnecessarily persistent copy of DH secrets.
- An encrypted packet from a DH session that no longer exists after app restart might not be decryptable; SQLite history only preserves plaintext successfully received before restart (encrypted at rest). Reliable recovery of such delayed packets is separate security/protocol work.
- Changing the account password without re-encrypting the local history makes the old history unreadable with the new password. Back up the original local database and preserve the old password until a rekey feature exists.
- Previous prototype builds stored their history only in memory; no migration can recover messages from a process that has already exited. Back up or copy any important chat text before installing this patch.
- Local SQLite file contents are encrypted, but metadata such as account ID, room ID, message UUID, and approximate row count are visible. Messages are plaintext in process memory while displayed.
- The demo still binds to localhost and does not authenticate the DH public keys. Do not deploy as a security-reviewed messenger.

## Build

MSYS2 UCRT64 prerequisite libraries already used by the server: `Qt6::Sql` (including the QSQLITE driver). On Windows, use the MSYS2 UCRT64 terminal or PowerShell with `C:\msys64\ucrt64\bin` at the front of PATH.

```powershell
cd C:\HyroGramm
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_PREFIX_PATH="C:/msys64/ucrt64" -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

CTest includes `HyroLocalHistoryTest` (correct/wrong password, restart persistence, message dedup, account/room separation, no plaintext in SQLite). New Stage 12.3 expected Qt-enabled tests: 13, including `HyroPasswordKdfTest`.

## UI acceptance test

1. Start PostgreSQL, RabbitMQ, and HyroGrammServer. Start two HyroGrammClient instances and log in as two different accounts.
2. Open a secret room on both clients and complete DH; send messages in both directions.
3. Switch between two rooms. Existing message history must stay visible after switching back.
4. Close one client, launch it again, log back into the same account using the same password and reopen the room. Previously displayed messages should be restored from SQLite.
5. Log out and log in as the other account. This account has its *own* encrypted history, not the first account's messages.
6. Right-click a room in the sidebar, select **Отключиться от комнаты (не закрывать)**, then click the same room to reconnect. The saved history must still be visible; session keys may be rotated.
7. Keep another client logged in while the first disconnects, and verify that the room remains in the active list and is not permanently closed.

The SQLite driver is essential. If the client reports `QSQLITE driver not loaded`, ensure the MSYS2 Qt6 SQL plugin `qsqlite.dll` and its dependencies are installed and found on PATH.
