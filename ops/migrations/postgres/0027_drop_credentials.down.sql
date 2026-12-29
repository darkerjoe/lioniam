-- Restore the legacy password credential table for rollback.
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
