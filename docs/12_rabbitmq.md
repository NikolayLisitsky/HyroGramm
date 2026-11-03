# HyroGramm Stage 8 — RabbitMQ AMQP 0-9-1 relay

## Scope

This stage adds a transport for ciphertext fragments. It DOES NOT yet implement a full
Qt chat client, reassembly, client-side packet verification, independent identity
verification for Diffie–Hellman, publisher confirms, or application rate limiting.

RabbitMQ is required by the course. Both the AMQP producer and the consumer live
inside `HyroGrammServer`; clients only speak to the authenticated HTTP API.
Server never receives encryption keys and treats fragment bytes as opaque.

## Windows installation

1. Install a RabbitMQ release with a compatible Erlang/OTP version. Follow the
   official compatibility guide: https://www.rabbitmq.com/docs/which-erlang
   Windows install guide: https://www.rabbitmq.com/docs/install-windows
2. Confirm the service is running (`Get-Service RabbitMQ`), and verify port 5672
   is reachable from localhost (`Test-NetConnection 127.0.0.1 -Port 5672`).
3. Enable the management plugin only if needed for local diagnostics; do not expose
   it publicly. Create a separate RabbitMQ user and a dedicated virtual host.
4. In **MSYS2 UCRT64** install the AMQP client library:

   ```bash
   pacman -S --needed mingw-w64-ucrt-x86_64-amqp-cpp
   ```

5. Set temporary credentials in the PowerShell session running the server:

   ```powershell
   $env:HYRO_AMQP_HOST = '127.0.0.1'
   $env:HYRO_AMQP_PORT = '5672'
   $env:HYRO_AMQP_VHOST = 'hyrogramm' # use '/' if no dedicated vhost
   $env:HYRO_AMQP_USER = 'hyro_broker'
   $credentials = Get-Credential -UserName 'hyro_broker' -Message 'RabbitMQ password'
   $env:HYRO_AMQP_PASSWORD = $credentials.GetNetworkCredential().Password
   ```

   Set `HYRO_DB_PASSWORD` as in earlier stages. Keep both secrets out of Git.

6. Stop the old server. Build from `C:\HyroGramm`:

   ```powershell
   $env:Path = 'C:\msys64\ucrt64\bin;' + $env:Path
   cmake -S . -B build -G 'MinGW Makefiles' -DCMAKE_PREFIX_PATH='C:/msys64/ucrt64' -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON
   cmake --build build --parallel
   ctest --test-dir build --output-on-failure
   .\build\HyroGrammServer.exe
   ```

   If AMQP-CPP isn't installed, set `-DHYROGRAMM_ENABLE_RABBITMQ=OFF` to
   build the older server with rooms but without the fragment API.

7. In a second PowerShell terminal:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\scripts\rabbitmq_smoke.ps1
   ```

## Protocol

`POST /api/rooms/{id}/fragments` (bearer auth; sender must have joined)

```json
{
  "packet_id":"19ad09b7-a9b6-4d43-b7cd-5d356f6e86ff",
  "index":0,
  "total":1,
  "ciphertext_base64":"AAECAyo="
}
```

The example bytes are *test opaque bytes*, not a cryptographically sealed packet.
The real client must first call `SecureMessage::seal`, then split the authenticated
packet into <=64 KiB fragments, and use unique packet IDs. The recipient must
reassemble fragments, verify HMAC, then decrypt. Unique `(packet_id,index)` values
should be deduplicated by the receiving client before saving or displaying.

If queue creation is still in progress, the server returns HTTP 202 with
`{"status":"queue_initializing"}`. Retry with backoff. Once submitted, the
server returns HTTP 202 `submitted_to_transport`: **not a publisher confirm**.
There is an uncertain-delivery window if the broker disconnects mid-publish.

`GET /api/rooms/{id}/fragments`: recipient must be joined; response returns
`receipt_id`, `packet_id`, `index`, `total`, `sender_id`, and base64 bytes.
The same pending fragment can be returned repeatedly until acknowledged.

`POST /api/rooms/{id}/fragments/{receipt_id}/ack`: authenticated recipient only.
This sends AMQP `basic.ack` and immediately discards the in-memory ciphertext
copy. It should be called only after the client has safely accepted the fragment.

## Message lifecycle

- RabbitMQ durable queues per (room, recipient), persistent ciphertext fragments
- The server is the only AMQP publisher and consumer
- Manual AMQP acknowledgement; unacknowledged deliveries are redelivered if the
  broker connection dies
- On room close/contact deletion the server removes the room's two queues
- The server does not persist delivered ciphertext in PostgreSQL
- ACK initiates logical removal from RabbitMQ; it cannot guarantee physical
  erasure from broker storage media or a hard disk

### Known limitations / not production-ready

- The basic DH relay still lacks authenticated peer identity keys
- There are no RabbitMQ publisher confirms or reconnect/dedup durability tests yet
- Server-fragment boundaries, metadata, and session membership are not bound to
  the encrypted HMAC unless the client includes that context in associated data
- This prototype has no TLS, per-user quotas, broker-side disk limits or
  end-to-end recovery behavior; keep HTTP and AMQP on localhost
- Long-term delivery guarantees, stale queue cleanup after a crash and robust
  file reassembly require further work
