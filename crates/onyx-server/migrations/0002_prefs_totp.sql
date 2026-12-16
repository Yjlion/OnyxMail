-- Per-user web client preferences (JSON object, see onyx_proto::Prefs).
ALTER TABLE users ADD COLUMN prefs TEXT NOT NULL DEFAULT '{}';

-- Two-factor authentication (RFC 6238 TOTP). Secrets are sealed with a key
-- derived from the server secret. `totp_pending` holds a secret during
-- enrolment until the user confirms a first code.
ALTER TABLE users ADD COLUMN totp_secret BLOB;
ALTER TABLE users ADD COLUMN totp_pending BLOB;
-- Last accepted time step: a code is never accepted twice.
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;

-- Single-use recovery codes (sha256 of the normalised code).
CREATE TABLE recovery_codes (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);
