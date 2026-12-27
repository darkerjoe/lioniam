DROP INDEX IF EXISTS outbox_events_sequence_idx;

ALTER TABLE outbox_events
    DROP COLUMN IF EXISTS sequence;
