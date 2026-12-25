-- Generalize the event history read model so non-Application aggregates can use it too.
CREATE TABLE IF NOT EXISTS domain_event_history (
    event_id UUID PRIMARY KEY,
    aggregate_type TEXT NOT NULL,
    aggregate_id UUID NOT NULL,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    projected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS domain_event_history_aggregate_time_idx
    ON domain_event_history (aggregate_type, aggregate_id, occurred_at DESC, event_id DESC);

INSERT INTO domain_event_history
    (event_id, aggregate_type, aggregate_id, event_type, payload, occurred_at, projected_at)
SELECT event_id, 'application', app_id, event_type, payload, occurred_at, projected_at
FROM application_event_history
ON CONFLICT (event_id) DO NOTHING;

DROP TABLE application_event_history;
