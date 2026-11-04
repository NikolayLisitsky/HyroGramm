# Stage 9 — Qt client

- Converted `HyroGrammClient` from a health-check stub into a usable desktop Qt Widgets interface.
- Added `ApiClient`, `ChatCrypto`, `MainWindow` and Qt-independent crypto integration tests.
- Added registration/login, authenticated contacts/requests, rooms and client-side DH.
- Added encrypted text messages with deterministic 48-KiB fragmentation; receiver verifies HMAC before ACK.
- Made the existing server AMQP-C++ connection handler explicit cast fix part of the full archive (already applied on the user's Windows machine).
- Added stage 9 setup and limitations in `docs/13_qt_client.md`.
- Next: verified identity keys, TLS, publisher confirms, SQLite local history, files, progress and UI refinements.
