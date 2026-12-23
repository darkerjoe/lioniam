-- Persist the OIDC claims request from authorization through code exchange and
-- subsequent UserInfo/ID-token issuance. Only whitelisted claims are honored.
ALTER TABLE oauth_authorize_requests ADD COLUMN IF NOT EXISTS claims TEXT NOT NULL DEFAULT '';
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS claims TEXT NOT NULL DEFAULT '';
