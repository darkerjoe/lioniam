-- Per-client optional claim release policy.
-- Standard clients keep the existing scope-based profile/email behavior while
-- the admin client retrieves email through the admin API instead of UserInfo.
ALTER TABLE applications
    ADD COLUMN IF NOT EXISTS claim_policy JSONB NOT NULL
    DEFAULT '{"id_token":["name"],"userinfo":["name","email"]}'::jsonb;

UPDATE applications
SET claim_policy = '{"id_token":["name"],"userinfo":["name"]}'::jsonb
WHERE slug = 'iam-admin';
