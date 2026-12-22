-- OAuth2/OIDC tables (landed early; protocol implementation follows in M3)
CREATE TABLE IF NOT EXISTS oauth_authorize_requests (
    id UUID PRIMARY KEY,
    app_id UUID NOT NULL REFERENCES applications (app_id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    state TEXT NULL,
    nonce TEXT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL,
    user_id UUID NULL REFERENCES users (id) ON DELETE SET NULL,
    session_id UUID NULL REFERENCES sessions (id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK (status IN ('pending_login', 'pending_authorization', 'completed', 'failed', 'expired')),
    error_code TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS oauth_authorize_requests_expires_idx ON oauth_authorize_requests (expires_at);
CREATE INDEX IF NOT EXISTS oauth_authorize_requests_status_idx ON oauth_authorize_requests (status);
CREATE INDEX IF NOT EXISTS oauth_authorize_requests_app_idx ON oauth_authorize_requests (app_id);

CREATE TABLE IF NOT EXISTS authorization_codes (
    id UUID PRIMARY KEY,
    code_hash TEXT NOT NULL UNIQUE,
    app_id UUID NOT NULL REFERENCES applications (app_id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id UUID NULL REFERENCES sessions (id) ON DELETE SET NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL,
    nonce TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS authorization_codes_app_idx ON authorization_codes (app_id);
CREATE INDEX IF NOT EXISTS authorization_codes_user_idx ON authorization_codes (user_id);
CREATE INDEX IF NOT EXISTS authorization_codes_expires_idx ON authorization_codes (expires_at);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id UUID PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    family_id UUID NOT NULL,
    app_id UUID NOT NULL REFERENCES applications (app_id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id UUID NULL REFERENCES sessions (id) ON DELETE SET NULL,
    scope TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    rotated_at TIMESTAMPTZ NULL,
    replaced_by_id UUID NULL,
    revoked_at TIMESTAMPTZ NULL,
    revoke_reason TEXT NULL
);

CREATE INDEX IF NOT EXISTS refresh_tokens_family_idx ON refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_idx ON refresh_tokens (user_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_app_idx ON refresh_tokens (app_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_expires_idx ON refresh_tokens (expires_at);

CREATE TABLE IF NOT EXISTS signing_keys (
    id UUID PRIMARY KEY,
    kid TEXT NOT NULL UNIQUE,
    alg TEXT NOT NULL,
    key_ref TEXT NOT NULL,
    public_jwk JSONB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('next', 'active', 'retired')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_at TIMESTAMPTZ NULL,
    retired_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS signing_keys_status_idx ON signing_keys (status);
CREATE INDEX IF NOT EXISTS signing_keys_activated_idx ON signing_keys (activated_at);
