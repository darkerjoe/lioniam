-- Standard OpenID Connect profile claims beyond the dedicated user columns.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS profile_claims JSONB NOT NULL DEFAULT '{}'::jsonb;

-- New clients receive the standard profile claim set in UserInfo. Existing
-- clients keep custom policies; only the two known defaults are migrated.
ALTER TABLE applications
    ALTER COLUMN claim_policy SET DEFAULT '{"id_token":["name"],"userinfo":["name","given_name","family_name","middle_name","nickname","preferred_username","profile","picture","website","gender","birthdate","zoneinfo","locale","updated_at","email"]}'::jsonb;

UPDATE applications
SET claim_policy = '{"id_token":["name"],"userinfo":["name","given_name","family_name","middle_name","nickname","preferred_username","profile","picture","website","gender","birthdate","zoneinfo","locale","updated_at","email"]}'::jsonb
WHERE claim_policy = '{"id_token":["name"],"userinfo":["name","email"]}'::jsonb;

UPDATE applications
SET claim_policy = '{"id_token":["name"],"userinfo":["name","given_name","family_name","middle_name","nickname","preferred_username","profile","picture","website","gender","birthdate","zoneinfo","locale","updated_at"]}'::jsonb
WHERE claim_policy = '{"id_token":["name"],"userinfo":["name"]}'::jsonb;
