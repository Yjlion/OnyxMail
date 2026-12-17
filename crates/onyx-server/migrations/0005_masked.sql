-- Masked email addresses (one per site/service), as Fastmail has them.
-- `label` (which site it is for, a description) is encrypted by the client;
-- the server only needs the address and its state to route mail.
--   pending:  created, not used yet; becomes enabled on its first message,
--             deleted if unused after a day.
--   enabled:  mail is delivered normally.
--   disabled: mail is accepted and filed in Trash.
--   deleted:  mail is refused. The address is never handed out again.
CREATE TABLE masked_addresses (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    guid            TEXT NOT NULL UNIQUE,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    address         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    state           TEXT NOT NULL,
    label           BLOB,
    created_at      INTEGER NOT NULL,
    last_message_at INTEGER,
    hlc             INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX masked_user ON masked_addresses(user_id);
