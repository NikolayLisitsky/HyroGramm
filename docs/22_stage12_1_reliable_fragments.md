# Stage 12.1 — Reliable fragmented delivery fix

## Symptom

Large attachments could stop at 6/183, 59/183, or another partial count. The sender
previously called a fragment «submitted_to_transport» as soon as its AMQP frames were
queued by AMQP-CPP. This was not an acknowledgement from RabbitMQ itself.

A separate bug allowed one paused packet to block polling of every other packet.

## Changes

1. The server now enables AMQP publisher confirmations (`confirmSelect`) and records
   the broker acknowledgement for each packet ID / fragment index. HTTP POST first
   returns `broker_confirm_pending` and only returns `broker_confirmed` after a
   genuine RabbitMQ publisher ACK. The client retries the SAME fragment while it
   is pending, with server-side de-duplication. On NACK, the next retry republishes.
2. The send progress moves forward only for confirmed fragments. This is **not**
   an end-to-end recipient delivery/read receipt.
3. A paused incoming packet no longer globally disables polling of other packets.
   Paused fragments remain unacknowledged and can be resumed.
4. Fast-polling is used only while new fragment bytes are actually arriving,
   preventing a tight loop on repeated/paused packets.
5. The server prints at most one diagnostic per 32 fragments plus boundaries.

## Limitations

- Windows Qt / AMQP-CPP compile and real broker interaction must be verified on the
  user's Windows machine. The available Linux environment only builds the crypto core.
- Broker publisher ACK confirms queue acceptance; delivery to the intended person's
  device and subsequent decryption need independent confirmation, planned for Stage 13.
- The in-memory broker-confirm table is bounded to 8192 recent confirmations; retries
  after an entry has expired (or a server restart) can create duplicate broker entries.
  The recipient deduplicates by packet/index and acknowledges multiple receipts.
- Cancelled transfers can still leave partial fragments in queues; cleaning one specific
  packet through the UI is still a future improvement. Do not purge a shared queue
  unless all its waiting messages are disposable.
- Sender retry cap: 100 checks at 200ms for pending confirms; transient AMQP outages
  should be handled explicitly in Stage 13.

## Install & verify (PowerShell)

1. Close both `HyroGrammClient` windows and stop `HyroGrammServer`; keep PostgreSQL
   and RabbitMQ running. Back up the project and SQLite files.
2. Extract the Stage12.1 patch into `C:\HyroGramm`, overwriting the existing files.
3. Rebuild both server and client:

```powershell
cd C:\HyroGramm
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_PREFIX_PATH="C:/msys64/ucrt64" -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

4. Start server and two clients as before; ensure server log says
   `RabbitMQ AMQP channel ready (publisher confirms enabled)`.
5. In a fresh test room, send three different files without clearing SQLite or
   RabbitMQ queues (e.g. 1 MiB, 12 MiB and 40 MiB). All progress counters should
   finish; save files and compare SHA256 with originals.
6. Cancel receiving a large file, leave that packet paused, then try sending a
   small text/file packet. It should arrive even while the large one is paused.
   Resume the original packet and check SHA256.
7. If a transfer stalls again, before stopping the server collect both:
   - `rabbitmqctl list_queues -p / name messages_ready messages_unacknowledged consumers`
   - server log, sender UI status, recipient UI `N/M` counters.

Re-run the tests only with both the updated server and both updated clients.
