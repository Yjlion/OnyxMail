-- Two-node replication. Rows get global ids (guid) so both nodes can refer
-- to the same user, mailbox or message; local ids, UIDs and modseqs stay
-- node-local. `*_hlc` columns hold the hybrid logical clock of the last
-- change that won (last-writer-wins).

ALTER TABLE users ADD COLUMN guid TEXT;
ALTER TABLE users ADD COLUMN state_hlc INTEGER NOT NULL DEFAULT 0;
UPDATE users SET guid = lower(hex(randomblob(16)));
CREATE UNIQUE INDEX users_guid ON users(guid);

ALTER TABLE mailboxes ADD COLUMN guid TEXT;
ALTER TABLE mailboxes ADD COLUMN name_hlc INTEGER NOT NULL DEFAULT 0;
-- System mailboxes have a guid derived from the user's, so both nodes agree
-- without exchanging them.
UPDATE mailboxes SET guid = CASE
    WHEN role IS NOT NULL THEN (SELECT guid FROM users WHERE users.id = mailboxes.user_id) || '-' || role
    ELSE lower(hex(randomblob(16))) END;
CREATE UNIQUE INDEX mailboxes_guid ON mailboxes(guid);

ALTER TABLE messages ADD COLUMN guid TEXT;
ALTER TABLE messages ADD COLUMN flags_hlc INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN place_hlc INTEGER NOT NULL DEFAULT 0;
UPDATE messages SET guid = lower(hex(randomblob(16)));
CREATE UNIQUE INDEX messages_guid ON messages(guid);

-- Changes made on this node, in order, for the peer to pull. Changes applied
-- from the peer are not logged again. Without replication the log is
-- truncated periodically.
CREATE TABLE repl_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    hlc         INTEGER NOT NULL,
    kind        TEXT NOT NULL,
    payload     TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);

-- Guids of deleted users, mailboxes and messages: a delete wins over
-- concurrent changes and a resync never brings them back.
CREATE TABLE repl_deleted (
    guid        TEXT PRIMARY KEY,
    deleted_at  INTEGER NOT NULL
);

-- Small key/value state: how far we pulled from the peer, how far the peer
-- pulled from us, last contact, counters.
CREATE TABLE repl_state (
    key     TEXT PRIMARY KEY,
    value   TEXT NOT NULL
);
