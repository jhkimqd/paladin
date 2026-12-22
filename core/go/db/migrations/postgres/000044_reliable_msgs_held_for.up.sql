BEGIN;
-- Set on a message that must not be sent until the transaction with this ID is dispatched
ALTER TABLE reliable_msgs ADD "held_for" UUID;
CREATE INDEX reliable_msgs_held_for ON reliable_msgs ("held_for") WHERE "held_for" IS NOT NULL;
COMMIT;
