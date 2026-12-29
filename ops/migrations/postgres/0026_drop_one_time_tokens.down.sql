-- Restore the legacy one-time token table for rollback.
CREATE TABLE IF NOT EXISTS one_time_tokens (
    id UUID PRIMARY KEY,
    purpose TEXT NOT NULL CHECK (purpose IN ('email_verification', 'registration_activation', 'password_reset')),
    token_hash TEXT NOT NULL UNIQUE,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('registration_request', 'user')),
    subject_id UUID NOT NULL,
    created_by_user_id UUID NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    metadata JSONB NULL
);

CREATE INDEX IF NOT EXISTS one_time_tokens_subject_idx ON one_time_tokens (subject_type, subject_id);
CREATE INDEX IF NOT EXISTS one_time_tokens_expires_idx ON one_time_tokens (expires_at);
