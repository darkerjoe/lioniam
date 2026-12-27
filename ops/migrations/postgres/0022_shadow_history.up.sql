-- Persistent shadow history read model and checkpoint for Liongo Projection.
CREATE TABLE IF NOT EXISTS domain_event_history_shadow (
    event_id UUID PRIMARY KEY,
    aggregate_type TEXT NOT NULL,
    aggregate_id UUID NOT NULL,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    projected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS domain_event_history_shadow_aggregate_time_idx
    ON domain_event_history_shadow (aggregate_type, aggregate_id, occurred_at DESC, event_id DESC);

CREATE TABLE IF NOT EXISTS shadow_projection_checkpoints (
    projection TEXT PRIMARY KEY,
    position BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
