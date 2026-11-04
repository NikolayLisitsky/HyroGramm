# Stage 9.2 — Room view, chat history and background delivery

## What changed

1. Qt's **Скрыть чат** button hides only the conversation view. It **does not**
   invoke `POST /api/rooms/{id}/leave` and does not rotate DH keys. This change
   makes it possible for the peer to deliver ciphertext while the recipient
   is displaying a different room or has hidden the chat.
2. Switching to a different room also leaves the previous server-side joined
   state intact. The client's `ChatCrypto` instances, DH epoch, partial packets,
   deduplication markers and displayed chat lines are cached by `room_id`.
3. Chat history is rendered from `roomHistory_` rather than being discarded by
   `chat_->clear()` when the view changes. `chat_->clear()` only clears the UI.
4. The RabbitMQ inbox is no longer purged as a side effect of an explicit
   `/leave` request. Actual room closure/contact deletion still deletes inboxes.
5. DH epoch values are now UUIDs rather than counters that restart from `1`
   when the server loses its in-memory room state.

## Important scope and security limits

- History and cached keys are **RAM-only**. They survive room switches and
  hiding a chat but **not** logout, closing the Qt process or reboot.
- Sending while the recipient is not currently viewing this room works only
  **after both clients previously established the same DH session** and neither
  has explicitly invalidated it via logout, manual `/leave` or a server restart.
- If the receiving client restarts and the DH epoch changes, it cannot decrypt
  the old queued ciphertext. Retaining broker messages doesn't recover the old
  key. Future encrypted SQLite history/keyring and authenticated offline
  key establishment are necessary for robust store-and-forward across restarts.
- If both applications are fully offline, neither can initiate new sends. A
  message submitted earlier can remain queued at RabbitMQ awaiting a recipient.
- The DH identity remains unauthenticated; this is a localhost educational
  prototype. No publisher confirms or complete end-to-end delivery receipts yet.

## Windows commands

After replacing files from the patch and stopping both clients and server:

```powershell
cd C:\HyroGramm
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_PREFIX_PATH="C:/msys64/ucrt64" -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Start the server with the existing `HYRO_DB_PASSWORD` and `HYRO_AMQP_*`
variables. In another PowerShell run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\rooms_multi_rejoin_smoke.ps1
.\scripts\rabbitmq_smoke.ps1
.\scripts\background_delivery_smoke.ps1
```

GUI test:

1. Launch two Qt clients and sign in. Open the same room on both and wait for
   DH exchange to complete.
2. A: send "before switching"; B: verify it appears.
3. B: click **Скрыть чат** or open a different room.
4. A: send "while hidden". B: return to the original room.
5. B: verify **both** messages appear, and send a response. Repeat for multiple
   room IDs (Camellia and RC6).
6. Close and reopen the Qt process: history **is not persisted yet**. The
   persistence layer is a subsequent, separate step.
