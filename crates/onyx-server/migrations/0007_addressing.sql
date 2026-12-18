-- Catch-all addresses: mail for an unknown address on `domain` goes to
-- `user_id`. Replicated as part of the owner's account state.
CREATE TABLE catchall (
    domain  TEXT PRIMARY KEY COLLATE NOCASE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX catchall_user ON catchall(user_id);
