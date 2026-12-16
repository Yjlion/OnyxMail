-- OnyxMail schema. Message content is never stored here in plaintext:
-- `summary` and blobs on disk are OpenPGP ciphertext.

CREATE TABLE users (
    id              INTEGER PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,          -- primary address, lower case
    display_name    TEXT,
    salt            BLOB,
    kdf_m           INTEGER,
    kdf_t           INTEGER,
    kdf_p           INTEGER,
    auth_hash       TEXT,                          -- argon2(auth_key), PHC string
    public_key      BLOB,                          -- binary OpenPGP certificate
    fingerprint     TEXT,
    locked_key      BLOB,                          -- private key sealed by the client
    is_admin        INTEGER NOT NULL DEFAULT 0,
    disabled        INTEGER NOT NULL DEFAULT 0,
    modseq          INTEGER NOT NULL DEFAULT 0,
    tombstone_floor INTEGER NOT NULL DEFAULT 0,    -- changes older than this were pruned
    created_at      INTEGER NOT NULL
);

CREATE TABLE invites (
    token_hash  TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at  INTEGER NOT NULL
);

CREATE TABLE sessions (
    token_hash  TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client      TEXT,
    created_at  INTEGER NOT NULL,
    last_used   INTEGER NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE aliases (
    address     TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE mailboxes (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    role         TEXT,
    uid_validity INTEGER NOT NULL,
    uid_next     INTEGER NOT NULL DEFAULT 1,
    UNIQUE (user_id, name)
);

CREATE TABLE messages (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mailbox_id   INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    uid          INTEGER NOT NULL,
    flags        TEXT NOT NULL DEFAULT '[]',       -- JSON array of IMAP flags
    size         INTEGER NOT NULL,
    received_at  INTEGER NOT NULL,
    blob_hash    TEXT NOT NULL,                    -- sha256 of the ciphertext blob
    summary      BLOB NOT NULL,                    -- encrypted summary
    modseq       INTEGER NOT NULL,
    UNIQUE (mailbox_id, uid)
);
CREATE INDEX messages_user_modseq ON messages(user_id, modseq);
CREATE INDEX messages_blob ON messages(blob_hash);

CREATE TABLE tombstones (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message_id  INTEGER NOT NULL,
    mailbox_id  INTEGER NOT NULL,
    uid         INTEGER NOT NULL,
    modseq      INTEGER NOT NULL,
    deleted_at  INTEGER NOT NULL
);
CREATE INDEX tombstones_user_modseq ON tombstones(user_id, modseq);

-- Mailbox list changes (create/rename/delete) bump this.
CREATE TABLE mailbox_changes (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    modseq      INTEGER NOT NULL
);
CREATE INDEX mailbox_changes_user ON mailbox_changes(user_id, modseq);

CREATE TABLE outbound (
    id            INTEGER PRIMARY KEY,
    user_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    mail_from     TEXT NOT NULL,
    rcpts         TEXT NOT NULL,                   -- JSON array, one domain per row
    sealed        BLOB NOT NULL,                   -- message sealed with the server queue key
    attempts      INTEGER NOT NULL DEFAULT 0,
    next_attempt  INTEGER NOT NULL,
    last_error    TEXT,
    created_at    INTEGER NOT NULL
);
CREATE INDEX outbound_due ON outbound(next_attempt);

CREATE TABLE send_log (
    user_id     INTEGER NOT NULL,
    sent_at     INTEGER NOT NULL,
    rcpts       INTEGER NOT NULL
);
CREATE INDEX send_log_user ON send_log(user_id, sent_at);
