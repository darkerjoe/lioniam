-- M6 generic authentication foundation.
-- Expand-only migration: old credential/registration tables remain until the
-- application switch and a separate contract migration.

ALTER TABLE users
    ALTER COLUMN email DROP NOT NULL;

ALTER TABLE users
    DROP CONSTRAINT IF EXISTS users_email_key,
    DROP CONSTRAINT IF EXISTS users_email_present_check;

CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique_nonempty
    ON users (lower(email))
    WHERE email IS NOT NULL AND btrim(email) <> '';

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS auth_method TEXT NULL,
    ADD COLUMN IF NOT EXISTS auth_provider TEXT NULL;

ALTER TABLE applications
    ADD COLUMN IF NOT EXISTS allowed_auth_methods TEXT[] NOT NULL DEFAULT ARRAY['password']::TEXT[];

ALTER TABLE applications
    DROP CONSTRAINT IF EXISTS applications_allowed_auth_methods_present_check,
    ADD CONSTRAINT applications_allowed_auth_methods_present_check
        CHECK (cardinality(allowed_auth_methods) > 0);

CREATE TABLE IF NOT EXISTS auth_providers (
    id UUID PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    method TEXT NOT NULL,
    driver TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT '',
    application_id UUID NULL REFERENCES applications (app_id) ON DELETE CASCADE,
    identity_space TEXT NOT NULL DEFAULT '',
    config JSONB NOT NULL DEFAULT '{}'::JSONB,
    secret_refs JSONB NOT NULL DEFAULT '{}'::JSONB,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT auth_providers_timestamps_check CHECK (updated_at >= created_at)
);

CREATE INDEX IF NOT EXISTS auth_providers_application_idx ON auth_providers (application_id, enabled);
CREATE INDEX IF NOT EXISTS auth_providers_method_idx ON auth_providers (method, enabled);

CREATE TABLE IF NOT EXISTS authenticators (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    method TEXT NOT NULL,
    driver TEXT NOT NULL,
    provider_id UUID NULL REFERENCES auth_providers (id) ON DELETE RESTRICT,
    subject TEXT NOT NULL,
    identifier TEXT NULL,
    secret_hash TEXT NULL,
    verified_at TIMESTAMPTZ NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ NULL,
    CONSTRAINT authenticators_timestamps_check CHECK (updated_at >= created_at)
);

CREATE INDEX IF NOT EXISTS authenticators_user_idx ON authenticators (user_id, status);
CREATE INDEX IF NOT EXISTS authenticators_provider_subject_idx ON authenticators (provider_id, subject);

CREATE TABLE IF NOT EXISTS identity_aliases (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    authenticator_id UUID NULL REFERENCES authenticators (id) ON DELETE SET NULL,
    namespace TEXT NOT NULL,
    alias_type TEXT NOT NULL,
    alias_value TEXT NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT identity_aliases_timestamps_check CHECK (updated_at >= created_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS identity_aliases_unique_key
    ON identity_aliases (namespace, alias_type, alias_value);
CREATE INDEX IF NOT EXISTS identity_aliases_user_idx ON identity_aliases (user_id);

CREATE TABLE IF NOT EXISTS auth_challenges (
    id UUID PRIMARY KEY,
    purpose TEXT NOT NULL,
    method TEXT NOT NULL,
    driver TEXT NOT NULL DEFAULT '',
    provider_id UUID NULL REFERENCES auth_providers (id) ON DELETE SET NULL,
    application_id UUID NULL REFERENCES applications (app_id) ON DELETE CASCADE,
    request_id TEXT NULL,
    user_id UUID NULL REFERENCES users (id) ON DELETE CASCADE,
    identifier TEXT NULL,
    challenge_hash TEXT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT auth_challenges_timestamps_check CHECK (updated_at >= created_at),
    CONSTRAINT auth_challenges_expiry_check CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS auth_challenges_lookup_idx
    ON auth_challenges (purpose, method, identifier, expires_at);
CREATE INDEX IF NOT EXISTS auth_challenges_expiry_idx ON auth_challenges (expires_at);
CREATE INDEX IF NOT EXISTS auth_challenges_app_request_idx ON auth_challenges (application_id, request_id);

-- One-time data seed for existing password accounts. The legacy credentials
-- table remains until the application switch is complete; no dual-write is
-- introduced by the new application code.
INSERT INTO authenticators (
    id, user_id, method, driver, provider_id, subject, identifier, secret_hash,
    verified_at, status, metadata, created_at, updated_at
)
SELECT gen_random_uuid(), c.user_id, 'password', 'password', NULL, lower(u.email), lower(u.email),
       c.secret_hash, u.email_verified_at, c.status, '{"legacy_password": true}'::JSONB,
       c.created_at, c.updated_at
FROM credentials c
JOIN users u ON u.id = c.user_id
WHERE c.type = 'password'
  AND u.email IS NOT NULL
  AND btrim(u.email) <> '';

INSERT INTO identity_aliases (
    id, user_id, authenticator_id, namespace, alias_type, alias_value, verified_at, created_at, updated_at
)
SELECT gen_random_uuid(), a.user_id, a.id, 'global', 'email', a.identifier,
       COALESCE(a.verified_at, a.created_at), now(), now()
FROM authenticators a
WHERE a.driver = 'password'
  AND a.identifier IS NOT NULL
  AND btrim(a.identifier) <> '';
