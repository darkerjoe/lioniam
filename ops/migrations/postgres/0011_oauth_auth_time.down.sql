ALTER TABLE refresh_tokens DROP COLUMN IF EXISTS auth_time;
ALTER TABLE authorization_codes DROP COLUMN IF EXISTS auth_time;
