-- Stage 12.4: server-side metadata notifications for each participant.
-- No message text, private keys or local history is stored here.
CREATE TABLE IF NOT EXISTS contact_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    peer_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action VARCHAR(8) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT contact_events_distinct CHECK(actor_id <> peer_id),
    CONSTRAINT contact_events_action CHECK(action IN ('accepted', 'removed'))
);
CREATE INDEX IF NOT EXISTS contact_events_actor_idx ON contact_events(actor_id, id);
CREATE INDEX IF NOT EXISTS contact_events_peer_idx ON contact_events(peer_id, id);
