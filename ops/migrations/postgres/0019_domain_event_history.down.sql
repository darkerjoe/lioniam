CREATE TABLE IF NOT EXISTS application_event_history (
    event_id UUID PRIMARY KEY,
    app_id UUID NOT NULL REFERENCES applications (app_id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    projected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS application_event_history_app_time_idx
    ON application_event_history (app_id, occurred_at DESC, event_id DESC);

INSERT INTO application_event_history
    (event_id, app_id, event_type, payload, occurred_at, projected_at)
SELECT event_id, aggregate_id, event_type, payload, occurred_at, projected_at
FROM domain_event_history
WHERE aggregate_type = 'application'
ON CONFLICT (event_id) DO NOTHING;

DROP TABLE domain_event_history;
