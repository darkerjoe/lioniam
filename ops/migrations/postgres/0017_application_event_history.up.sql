-- Read model projected from application domain events delivered through the outbox.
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
