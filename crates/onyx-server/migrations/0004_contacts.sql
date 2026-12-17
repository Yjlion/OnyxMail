-- Address book (see onyx_crypto::contact). `signed_card` is readable by the
-- server (UID, name, email addresses); `encrypted_card` is not.
CREATE TABLE contacts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    guid            TEXT NOT NULL UNIQUE,
    uid             TEXT NOT NULL,
    signed_card     TEXT NOT NULL,
    signed_sig      BLOB NOT NULL,
    encrypted_card  BLOB NOT NULL,
    encrypted_sig   BLOB NOT NULL,
    updated_at      INTEGER NOT NULL,
    hlc             INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX contacts_user ON contacts(user_id);

-- The email addresses of each contact, for the trusted-sender check.
CREATE TABLE contact_emails (
    contact_id  INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email       TEXT NOT NULL COLLATE NOCASE
);
CREATE INDEX contact_emails_lookup ON contact_emails(user_id, email);
CREATE INDEX contact_emails_contact ON contact_emails(contact_id);

-- Senders a user always accepts: `name@example.com` or `@example.com`.
CREATE TABLE sender_allow (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    pattern     TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY (user_id, pattern)
);
