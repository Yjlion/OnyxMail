-- Storage quota per user, in bytes of encrypted mail: NULL follows
-- [limits] default_quota, 0 means unlimited.
ALTER TABLE users ADD COLUMN quota_bytes INTEGER;
