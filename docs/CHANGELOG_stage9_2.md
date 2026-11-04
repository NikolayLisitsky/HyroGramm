# Stage 9.2: Fixing disappearing chats and delivery while not viewing a room

- Qt view switching/hiding does not terminate the DH room session.
- Per-room in-memory chat history, cached DH keys, partial fragments and deduplication markers.
- Explicit room closure still invalidates the room and its RabbitMQ inbox.
- Explicit HTTP `/leave` now retains queued encrypted fragments (old-epoch
  fragments still require archived keys, not yet implemented).
- UUID room epoch prevents accidental reuse of stale sessions after server
  restart or all participants leaving.
- Added `scripts/background_delivery_smoke.ps1` transport regression.

See `docs/15_background_chats.md` for limits and instructions.
