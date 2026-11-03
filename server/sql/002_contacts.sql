-- Stage 6: contact requests and accepted connections.
-- A single canonical row per unordered user pair prevents duplicates and crossing requests.
-- Rejecting/cancelling a pending request or deleting a contact removes the row.
CREATE TABLE IF NOT EXISTS contact_links (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_low_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_high_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_by BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status VARCHAR(8) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    accepted_at TIMESTAMPTZ,
    CONSTRAINT contact_links_order CHECK (user_low_id < user_high_id),
    CONSTRAINT contact_links_sender CHECK (requested_by IN (user_low_id, user_high_id)),
    CONSTRAINT contact_links_status CHECK (status IN ('pending', 'accepted')),
    CONSTRAINT contact_links_acceptance CHECK (
        (status = 'pending' AND accepted_at IS NULL) OR
        (status = 'accepted' AND accepted_at IS NOT NULL)
    ),
    CONSTRAINT contact_links_unique_pair UNIQUE (user_low_id, user_high_id)
);

CREATE INDEX IF NOT EXISTS contact_links_low_status_idx
    ON contact_links(user_low_id, status);
CREATE INDEX IF NOT EXISTS contact_links_high_status_idx
    ON contact_links(user_high_id, status);
