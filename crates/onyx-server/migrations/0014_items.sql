-- Small per-user objects written by clients (see src/items.rs): learned
-- keys, calendars, events, push subscriptions. What `data` holds depends on
-- `kind`; anything private in it is encrypted by the client.
CREATE TABLE items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    -- Name within the kind: a random id, a keyed hash, or an event's UID.
    tag         TEXT NOT NULL,
    -- For events: the tag of their calendar.
    parent      TEXT NOT NULL DEFAULT '',
    -- Empty once deleted (the row stays so that clients and the other
    -- replica learn about it).
    data        BLOB NOT NULL,
    -- For events: the time they cover (unix seconds), NULL when open-ended.
    starts_at   INTEGER,
    ends_at     INTEGER,
    modseq      INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    hlc         INTEGER NOT NULL,
    UNIQUE (user_id, kind, parent, tag)
);
CREATE INDEX items_changes ON items(user_id, kind, parent, modseq);
CREATE INDEX items_range ON items(user_id, kind, parent, starts_at);
