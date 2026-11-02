-- HyroGramm, stage 5. Idempotent initial PostgreSQL schema.
-- Actual message payloads and session keys are never stored here.
CREATE TABLE IF NOT EXISTS users (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login VARCHAR(32) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT users_login_format CHECK (login ~ '^[a-z][a-z0-9_]{2,31}$')
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT session_token_hash_size CHECK (octet_length(token_hash) = 32)
);

CREATE INDEX IF NOT EXISTS auth_sessions_expiration_idx ON auth_sessions(expires_at);
