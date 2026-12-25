DROP INDEX IF EXISTS outbox_events_claim_lease_idx;

ALTER TABLE outbox_events
    DROP COLUMN IF EXISTS claimed_until,
    DROP COLUMN IF EXISTS claimed_by;
