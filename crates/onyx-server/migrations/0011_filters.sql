-- Filter rules. Rules that only look at the envelope run here, on
-- delivery, and are stored as JSON in plaintext (they hold addresses and
-- folder names). Rules on headers run in the client: the server keeps
-- them only as an OpenPGP message encrypted to the user.
ALTER TABLE users ADD COLUMN filter_rules TEXT NOT NULL DEFAULT '[]';
ALTER TABLE users ADD COLUMN client_rules BLOB;
