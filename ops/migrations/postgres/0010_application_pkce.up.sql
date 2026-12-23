-- Allow per-client PKCE policy. The default remains required; OIDF Basic OP
-- conformance clients explicitly opt out.
ALTER TABLE applications
    ADD COLUMN IF NOT EXISTS require_pkce BOOLEAN NOT NULL DEFAULT TRUE;
