-- Stage 7: metadata only, no messages, private keys, session keys or public DH values.
-- A room remains recorded as closed for audit / historical metadata, but the active
-- DH public keys live only in volatile application memory and are purged on leave/close.
CREATE TABLE IF NOT EXISTS secret_rooms (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    creator_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    peer_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cipher VARCHAR(8) NOT NULL,
    mode VARCHAR(12) NOT NULL,
    padding VARCHAR(12) NOT NULL,
    status VARCHAR(8) NOT NULL DEFAULT 'open',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at TIMESTAMPTZ,
    CONSTRAINT secret_rooms_distinct_users CHECK (creator_id <> peer_id),
    CONSTRAINT secret_rooms_cipher CHECK (cipher IN ('Camellia', 'RC6')),
    CONSTRAINT secret_rooms_mode CHECK (mode IN ('ECB', 'CBC', 'PCBC', 'CFB', 'OFB', 'CTR', 'RandomDelta')),
    CONSTRAINT secret_rooms_padding CHECK (padding IN ('Zeros', 'ANSI_X923', 'PKCS7', 'ISO10126')),
    CONSTRAINT secret_rooms_status CHECK (status IN ('open', 'closed')),
    CONSTRAINT secret_rooms_close_timestamp CHECK (
        (status = 'open' AND closed_at IS NULL) OR
        (status = 'closed' AND closed_at IS NOT NULL))
);

-- Stage 9: multiple independent rooms per accepted contact pair are allowed.
-- DROP INDEX also migrates databases created by stage 7, 8 and 9 without altering room metadata.
DROP INDEX IF EXISTS secret_rooms_one_open_per_pair;
CREATE INDEX IF NOT EXISTS secret_rooms_pair_open_idx
    ON secret_rooms (LEAST(creator_id, peer_id), GREATEST(creator_id, peer_id))
    WHERE status = 'open';

CREATE INDEX IF NOT EXISTS secret_rooms_creator_open_idx ON secret_rooms(creator_id) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS secret_rooms_peer_open_idx ON secret_rooms(peer_id) WHERE status = 'open';
