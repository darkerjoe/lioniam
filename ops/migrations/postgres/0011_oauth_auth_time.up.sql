-- Preserve the original user authentication time across authorization codes and
-- refresh token rotations so ID token auth_time stays stable for a session.
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS auth_time TIMESTAMPTZ;
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS auth_time TIMESTAMPTZ;

UPDATE authorization_codes ac
SET auth_time = COALESCE(
    (SELECT s.authenticated_at FROM sessions s WHERE s.id = ac.session_id),
    ac.created_at
)
WHERE ac.auth_time IS NULL;

UPDATE refresh_tokens rt
SET auth_time = COALESCE(
    (SELECT s.authenticated_at FROM sessions s WHERE s.id = rt.session_id),
    rt.created_at
)
WHERE rt.auth_time IS NULL;

ALTER TABLE authorization_codes ALTER COLUMN auth_time SET DEFAULT now();
ALTER TABLE refresh_tokens ALTER COLUMN auth_time SET DEFAULT now();
ALTER TABLE authorization_codes ALTER COLUMN auth_time SET NOT NULL;
ALTER TABLE refresh_tokens ALTER COLUMN auth_time SET NOT NULL;
