-- Password-protected messages for people outside OnyxMail. The blob is an
-- OpenPGP message encrypted with a password the server never sees; the
-- link token is stored only as a hash. Rows are deleted once expired.
CREATE TABLE external_messages (
    id          INTEGER PRIMARY KEY,
    guid        TEXT NOT NULL UNIQUE,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    blob_hash   TEXT NOT NULL,
    size        INTEGER NOT NULL,
    sender      TEXT NOT NULL,
    hint        TEXT,
    expires_at  INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    -- First time the link was opened, on this server (not replicated).
    opened_at   INTEGER
);
CREATE INDEX external_messages_user ON external_messages(user_id);
CREATE INDEX external_messages_expiry ON external_messages(expires_at);
CREATE INDEX external_messages_blob ON external_messages(blob_hash);
