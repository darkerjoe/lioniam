-- Mark authorization code reuse and link refresh tokens back to the code so a
-- detected reuse can revoke every token derived from that code.
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS reused_at TIMESTAMPTZ;
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS code_id UUID NULL REFERENCES authorization_codes(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS refresh_tokens_code_idx ON refresh_tokens (code_id);
