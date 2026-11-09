# Stage 12.4 — Contact removal without destroying old chats

## Goal

Deleting a contact must revoke messaging in **both** directions while preserving
room identifiers and encrypted local history. Sending a new request alone does not
reactivate messaging; the request must be accepted.

## Implementation

- `DELETE /api/contacts/{user_id}` atomically deletes the accepted contact link,
  records a `removed` event and discovers all still-open rooms. After commit,
  their volatile DH session state is forgotten and their AMQP inbox queues are
  dropped. The `secret_rooms` table is **not** modified.
- `POST /api/contacts/requests/{id}/accept` now atomically accepts a request
  and records an `accepted` event. This works both for first acceptance and
  reacceptance of a previously removed user.
- `GET /api/rooms` includes both active and temporarily inaccessible room
  metadata, each with an authoritative `contact_active` boolean.
- The rest of the room HTTP endpoints still require an accepted contact link.
  Neither peer can use send, receive, ACK, join, DH, leave or close while removed.
- `GET /api/contacts/events?after={id}` returns an authenticated, cursor-paged
  stream of pair events with room IDs for **both** account holders.
  The `contact_active_now` flag avoids erasing a new transfer if an old
  removal event is replayed after the contact has already been reaccepted.
- The clients poll events, show system notifications and store a copy in
  encrypted local SQLite under stable `contact-event-{id}` IDs. Re-reading the
  stream after restart does not duplicate messages.
- The Qt contact tab has a dedicated **Удалить выбранный контакт** button.
  The confirmation dialog displays the @login and has "Подтвердить удаление"
  and "Отмена" actions.
- Old rooms stay listed as "Контакт удалён"; they can be opened to view
  saved messages, but composing and attaching are disabled. After a new
  contact acceptance they become joinable again with fresh DH keys.

## Notes / boundaries

System notifications are account/contact **metadata**, not encrypted chat
messages: the server already knows who is in an accepted contact relationship.
The server does not store old chat plaintext.

Deleting a contact drops undelivered fragments in RabbitMQ rather than
attempting to revive stale ciphertext after a new DH handshake. Completed
messages and attachments in SQLite remain.

Local SQLite histories remain tied to the login password. Losing a user's
local database means the server cannot reconstruct old message contents.

## Verification

- Build all targets, run `ctest` (13 tests), run
  `scripts/contact_restore_smoke.ps1` with a running Stage12.4 server.
- Run the UI scenario with two accounts and at least two existing rooms:
  cancel deletion, confirm deletion, both sides see old history and removal
  notices, both cannot send, re-request/reaccept, both can continue in the
  *original room IDs*, and both see addition notices.
