-- Restore the legacy self-registration request table for rollback.
CREATE TABLE IF NOT EXISTS user_registration_requests (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    requested_tenant_id UUID NULL REFERENCES tenants (id) ON DELETE SET NULL,
    source_app_id UUID NULL REFERENCES applications (app_id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK (status IN ('pending_email_verification', 'pending_review', 'approved_pending_activation', 'completed', 'rejected', 'cancelled', 'expired')),
    email_verified_at TIMESTAMPTZ NULL,
    reviewed_by_user_id UUID NULL REFERENCES users (id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ NULL,
    reject_reason TEXT NULL,
    created_user_id UUID NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS registration_requests_status_idx ON user_registration_requests (status, created_at);
CREATE INDEX IF NOT EXISTS registration_requests_email_idx ON user_registration_requests (email, status);
CREATE INDEX IF NOT EXISTS registration_requests_tenant_idx ON user_registration_requests (requested_tenant_id, status);
