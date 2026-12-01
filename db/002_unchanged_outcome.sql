-- Distinguish a successful containment from a desired state already in place.
-- This is safe to run once against a Day 8 ledger, and the guard makes it
-- harmless when applied by a deployment that already used the updated base.

BEGIN;

ALTER TABLE chest.actions
    DROP CONSTRAINT IF EXISTS actions_outcome_known;

ALTER TABLE chest.actions
    ADD CONSTRAINT actions_outcome_known
    CHECK (outcome IN ('planned', 'refused', 'succeeded', 'unchanged', 'failed'));

COMMIT;
