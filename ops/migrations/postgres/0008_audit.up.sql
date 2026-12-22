-- Audit and throttling tables (outbox_events is created in 0001_platform)
CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    tenant_id UUID NULL REFERENCES tenants (id) ON DELETE SET NULL,
    app_id UUID NULL REFERENCES applications (app_id) ON DELETE SET NULL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'app', 'system', 'anonymous')),
    actor_id TEXT NULL,
    actor_ip INET NULL,
    action TEXT NOT NULL,
    target_type TEXT NULL,
    target_id TEXT NULL,
    result TEXT NOT NULL CHECK (result IN ('success', 'denied', 'error')),
    reason TEXT NULL,
    request_id TEXT NULL,
    metadata JSONB NULL
);

CREATE INDEX IF NOT EXISTS audit_events_tenant_time_idx ON audit_events (tenant_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_actor_time_idx ON audit_events (actor_type, actor_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_action_time_idx ON audit_events (action, occurred_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_time_idx ON audit_events (occurred_at DESC);

CREATE TABLE IF NOT EXISTS auth_throttles (
    key TEXT PRIMARY KEY,
    window_started_at TIMESTAMPTZ NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    blocked_until TIMESTAMPTZ NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
