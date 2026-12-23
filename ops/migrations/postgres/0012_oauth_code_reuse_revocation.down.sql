DROP INDEX IF EXISTS refresh_tokens_code_idx;
ALTER TABLE refresh_tokens DROP COLUMN IF EXISTS code_id;
ALTER TABLE authorization_codes DROP COLUMN IF EXISTS reused_at;
