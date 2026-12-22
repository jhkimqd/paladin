BEGIN;
-- Without the column these messages would be sent
DELETE FROM reliable_msgs WHERE "held_for" IS NOT NULL;
DROP INDEX reliable_msgs_held_for;
ALTER TABLE reliable_msgs DROP COLUMN "held_for";
COMMIT;
