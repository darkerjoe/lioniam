-- M2 identity base tables
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    email_verified_at TIMESTAMPTZ NULL,
    display_name TEXT NOT NULL,
    locale TEXT NULL,
    timezone TEXT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'disabled', 'pending_deletion', 'deleted')),
    last_login_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at TIMESTAMPTZ NULL,
    deleted_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS users_status_idx ON users (status);

CREATE TABLE IF NOT EXISTS credentials (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    type TEXT NOT NULL CHECK (type IN ('password')),
    secret_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ NULL,
    CONSTRAINT credentials_user_type_key UNIQUE (user_id, type)
);

CREATE INDEX IF NOT EXISTS credentials_user_idx ON credentials (user_id);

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

CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    authenticated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    idle_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    revoke_reason TEXT NULL,
    ip INET NULL,
    user_agent TEXT NULL
);

CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_idle_expires_idx ON sessions (idle_expires_at);
CREATE INDEX IF NOT EXISTS sessions_absolute_expires_idx ON sessions (absolute_expires_at);
