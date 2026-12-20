-- Messages held back for scheduled sending (and the undo-send delay).
-- `sealed` is the whole send request, sealed with the queue key like the
-- outbound queue. `summary` is the sender's encrypted Sent-copy summary,
-- for listing. Its recipients count against the hourly limit when it is
-- scheduled. Node-local, like `outbound`: each server sends what it
-- accepted.
CREATE TABLE scheduled_sends (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    send_at    INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    summary    BLOB NOT NULL,
    sealed     BLOB NOT NULL,
    -- The send_log row that counted its recipients (forgotten on cancel).
    log_id     INTEGER
);
CREATE INDEX scheduled_due ON scheduled_sends(send_at);
CREATE INDEX scheduled_user ON scheduled_sends(user_id);
