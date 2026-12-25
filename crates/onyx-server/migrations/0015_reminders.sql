-- When the next reminder of an event is due (unix seconds). Worked out from
-- its reminder card on each server; not replicated.
ALTER TABLE items ADD COLUMN remind_at INTEGER;
CREATE INDEX items_reminders ON items(remind_at) WHERE remind_at IS NOT NULL;
