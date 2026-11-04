# HyroGramm — RabbitMQ deferred inbox fix

## Symptom

`background_delivery_smoke.ps1` could submit an opaque fragment while the recipient was not joined, yet fail to retrieve it after the recipient joined.

## Transport change

`RabbitRelay::ensureInbox(roomId, recipientId, subscribe)` now performs two separate actions:

- `subscribe=false` (sender's `POST /api/rooms/{id}/fragments`): **declare** the durable RabbitMQ inbox; do **not** consume it.
- `subscribe=true` (recipient's `GET /api/rooms/{id}/fragments`): declare if needed, then start the RabbitMQ consumer. Incoming delivery tags remain unacked until the recipient's `POST .../ack`.

The server no longer starts reading the recipient's inbox merely because the sender sends a message. Messages can remain `messages_ready` at RabbitMQ until the recipient polls. When the recipient polls, a consumer receives them and exposes the fragments to the authenticated HTTP API.

The implementation continues to require the sender to have joined the room. The recipient can join later, even if they were not joined at the moment of publishing.

## Windows verification

Stop the server (and close any running clients), then replace the files from the patch archive in `C:\HyroGramm`. Rebuild:

```powershell
cd C:\HyroGramm
$env:Path = 'C:\msys64\ucrt64\bin;' + $env:Path
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Start `HyroGrammServer.exe` in a PowerShell where `HYRO_DB_PASSWORD` and the `HYRO_AMQP_*` variables have been set. In another PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\rabbitmq_smoke.ps1
.\scripts\background_delivery_smoke.ps1
```

Expected final line of the latter is `HyroGramm background delivery smoke: ALL PASS`.

If it still fails, the smoke script now prints the last API polling status, visible fragment count, expected packet UUID and visible packet UUIDs. Check server logs for broker errors. Optionally run `rabbitmqctl.bat list_queues name messages_ready messages_unacknowledged consumers` from RabbitMQ's `sbin` folder to inspect broker state. Avoid posting secrets or credentials in diagnostics.

## Limitations

This patch fixes deferred transport while the recipient is not joined. It does not provide publisher confirms, encrypted persistent client history, preservation of decryption keys after app logout, or authenticated DH. Consequently `submitted_to_transport` still does not prove durable broker acceptance, nor that the recipient can decrypt a packet after losing the session key. Those must be addressed separately before claiming reliable end-to-end offline messaging.
