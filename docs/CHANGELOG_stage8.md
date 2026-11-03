# Stage 8 changelog — RabbitMQ transport prototype

- Added `RabbitRelay` based on AMQP-CPP + Qt's `QTcpSocket`.
- Added one durable inbox per `(room, recipient)`.
- Added server AMQP producer and asynchronous consumer with manual `basic.ack`.
- Added authenticated fragment send/get/ack endpoints. No client connects to AMQP.
- Added binary-safe base64 fragment envelope and bounds validation.
- Added cleanup when rooms close, contacts are deleted or DH sessions are left.
- Added an end-to-end HTTP API transport smoke script and protocol unit test.
- Kept database schema and cryptography unchanged.

This is not a production-secure messenger; it requires client-side DH identity verification,
packet reassembly/decryption, publisher confirms, quotas, and more integration tests.
