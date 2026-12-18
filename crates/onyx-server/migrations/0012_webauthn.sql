-- Passkeys (WebAuthn) as a second sign-in factor. The public key is a
-- COSE key; the credential ID and public key are not secret.
CREATE TABLE webauthn_credentials (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cred_id     BLOB NOT NULL UNIQUE,
    public_key  BLOB NOT NULL,
    alg         INTEGER NOT NULL,
    sign_count  INTEGER NOT NULL DEFAULT 0,
    name        TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    last_used   INTEGER
);
CREATE INDEX webauthn_credentials_user ON webauthn_credentials(user_id);
