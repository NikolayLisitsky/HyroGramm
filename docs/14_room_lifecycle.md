> Historical stage-9 notes. Stage 12.4 supersedes the old contact-deletion behavior.
> Deleting a contact now **blocks** both users but **preserves** their open rooms,
> so both can rejoin old room IDs after a new accepted contact request.

# Stage 9.1: room lifecycle improvements

- Multiple open rooms for the same accepted contact pair are allowed. Each has
  an independent `room_id`, DH state and RabbitMQ inbox.
- Database migration runs automatically on server startup from `003_rooms.sql`: 
  it drops `secret_rooms_one_open_per_pair` and adds nonunique `secret_rooms_pair_open_idx`.
  Existing rooms are preserved. On first start look for:
  `DROP INDEX IF EXISTS secret_rooms_one_open_per_pair`.
- `POST /api/rooms/{id}/leave` removes *only* the member's joined state, clears
  published DH keys for both members, and leaves room metadata open.
- `GET /api/rooms/{id}/session` returns joined/both_joined/both_keys_published
  and a room-scoped `epoch` string. An epoch change causes both Qt clients
  to reset local DH and publish fresh public keys.
- `GET /api/rooms/{id}/dh/peer-key` includes `epoch` even while waiting.
- The Qt UI exposes `Присоединиться` to reconnect after leaving.
- `POST /api/rooms/{id}/close` closes only this room; removing an accepted
  contact no longer closes those rooms as of Stage 12.4.
- Old locally displayed chat messages are not persistent history. Messages
  encrypted for a previous DH epoch cannot be decrypted in the new epoch.
- Security caveats unchanged: DH peer identity is not authenticated, AMQP
  publisher confirms and end-to-end delivery receipts are still future work.

Verification on Windows (PowerShell):

```powershell
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_PREFIX_PATH="C:/msys64/ucrt64" -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
.\scripts\rooms_smoke.ps1
.\scripts\rooms_multi_rejoin_smoke.ps1
.\scripts\rabbitmq_smoke.ps1
```

After rebuilding, restart `HyroGrammServer.exe` with your previously configured
`HYRO_DB_PASSWORD` and AMQP environment variables. Only then run smoke tests.
