ALTER TABLE applications
    ALTER COLUMN claim_policy SET DEFAULT '{"id_token":["name"],"userinfo":["name","email"]}'::jsonb;

UPDATE applications
SET claim_policy = '{"id_token":["name"],"userinfo":["name","email"]}'::jsonb
WHERE claim_policy = '{"id_token":["name"],"userinfo":["name","given_name","family_name","middle_name","nickname","preferred_username","profile","picture","website","gender","birthdate","zoneinfo","locale","updated_at","email"]}'::jsonb;

UPDATE applications
SET claim_policy = '{"id_token":["name"],"userinfo":["name"]}'::jsonb
WHERE claim_policy = '{"id_token":["name"],"userinfo":["name","given_name","family_name","middle_name","nickname","preferred_username","profile","picture","website","gender","birthdate","zoneinfo","locale","updated_at"]}'::jsonb;

ALTER TABLE users DROP COLUMN IF EXISTS profile_claims;
