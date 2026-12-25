-- Multi-worker Outbox claiming lease.
ALTER TABLE outbox_events
    ADD COLUMN IF NOT EXISTS claimed_by TEXT NULL,
    ADD COLUMN IF NOT EXISTS claimed_until TIMESTAMPTZ NULL;

CREATE INDEX IF NOT EXISTS outbox_events_claim_lease_idx
    ON outbox_events (claimed_until)
    WHERE published_at IS NULL;
