-- M2 application/catalog tables
CREATE TABLE IF NOT EXISTS applications (
    app_id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    is_system BOOLEAN NOT NULL DEFAULT FALSE,
    client_type TEXT NULL CHECK (client_type IN ('confidential', 'public')),
    token_endpoint_auth_method TEXT NULL CHECK (token_endpoint_auth_method IN ('client_secret_basic', 'client_secret_post', 'none')),
    allowed_grant_types TEXT[] NOT NULL DEFAULT '{}',
    redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    post_logout_redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    allowed_scopes TEXT[] NOT NULL DEFAULT '{}',
    branding JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by_user_id UUID NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS applications_status_idx ON applications (status);
CREATE INDEX IF NOT EXISTS applications_system_idx ON applications (is_system);

CREATE TABLE IF NOT EXISTS app_secrets (
    id UUID PRIMARY KEY,
    app_id UUID NOT NULL REFERENCES applications (app_id) ON DELETE CASCADE,
    secret_prefix TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'retired', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NULL,
    retired_at TIMESTAMPTZ NULL,
    created_by_user_id UUID NULL REFERENCES users (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS app_secrets_app_status_idx ON app_secrets (app_id, status);

CREATE TABLE IF NOT EXISTS application_requests (
    id UUID PRIMARY KEY,
    applicant_user_id UUID NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    post_logout_redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    allowed_grant_types TEXT[] NOT NULL DEFAULT '{}',
    allowed_scopes TEXT[] NOT NULL DEFAULT '{}',
    permission_catalog JSONB NULL,
    status TEXT NOT NULL CHECK (status IN ('pending_review', 'approved', 'rejected', 'cancelled')),
    reviewer_user_id UUID NULL REFERENCES users (id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ NULL,
    reject_reason TEXT NULL,
    created_app_id UUID NULL REFERENCES applications (app_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS application_requests_status_idx ON application_requests (status, created_at);
CREATE INDEX IF NOT EXISTS application_requests_applicant_idx ON application_requests (applicant_user_id);

CREATE TABLE IF NOT EXISTS resource_types (
    id UUID PRIMARY KEY,
    app_id UUID NOT NULL REFERENCES applications (app_id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    description TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT resource_types_app_key_key UNIQUE (app_id, key)
);

CREATE TABLE IF NOT EXISTS permissions (
    id UUID PRIMARY KEY,
    app_id UUID NOT NULL REFERENCES applications (app_id) ON DELETE RESTRICT,
    permission_key TEXT NOT NULL UNIQUE,
    resource_type TEXT NOT NULL,
    action TEXT NOT NULL,
    description TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS permissions_app_resource_idx ON permissions (app_id, resource_type);
CREATE INDEX IF NOT EXISTS permissions_resource_action_idx ON permissions (resource_type, action);
