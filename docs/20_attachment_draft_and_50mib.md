# Attachment staging and 50-MiB files

- Attachment picker **stages** only; the selected filename and size are displayed next to **Убрать ✕**. Selecting/cancelling the file dialog does not publish any fragment.
- **Отправить** starts reading, encrypting and publishing. Clicking **Убрать** cancels the local draft (before sending). Draft text is retained for a separate message, because captions are not implemented yet.
- Files changed, moved or removed between selection and Send are rejected. The draft must be selected again.
- File size ceiling is **50 MiB (52,428,800 bytes)**; files bigger than this are rejected. The existing 48-KiB transport fragment size is unchanged.
- This requires **1067 fragments** for a maximal encrypted packet; the server and client now accept up to 1280 fragment indices, and AMQP QoS is 1536 so the entire packet can be delivered without deadlock before ACK.
- Binaries are still loaded and sealed as one authenticated packet: high RAM usage and temporary UI stalls are expected, and 50-MiB transfers may take time. Stage 12 should implement asynchronous workers, progress and cancellation.
- While large packets are being assembled, the client now polls subsequent transport batches more frequently instead of waiting for the normal chat timer.
- The previously implemented shared HMAC, SQLite encryption, and RabbitMQ routes are unchanged. No plaintext file is stored on the server.

## Smoke test

1. Apply patch to the project from Stage 11; stop both clients and server during build.
2. Start server (PostgreSQL + RabbitMQ) and two Qt clients. Open the same room.
3. Click **📎 Файл**, select `sample.zip`, verify its filename appears; verify recipient has received nothing. Click **Убрать ✕**; again recipient receives nothing.
4. Select `sample.zip` again, press **Отправить**, verify receipt, then save via UI and compare SHA-256 hashes.
5. Send a 10-MiB attachment and, as an extended stress test, a 50-MiB one (not larger). Check correct decryption and local SQLite restore after restart.
6. Check that a file larger than 50 MiB is rejected before reading, switching rooms clears staged drafts, and ordinary text messages still work.
7. Run `ctest --test-dir build --output-on-failure` and `scripts/attachments_transport_smoke.ps1`.

**Caution:** This is still a localhost educational prototype; DH identity is not authenticated and RabbitMQ publisher confirms are not yet implemented.
