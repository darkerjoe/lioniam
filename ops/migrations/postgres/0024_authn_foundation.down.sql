-- Revert M6 generic authentication foundation (no legacy data rewrite).

DROP TABLE IF EXISTS auth_challenges;
DROP TABLE IF EXISTS identity_aliases;
DROP TABLE IF EXISTS authenticators;
DROP TABLE IF EXISTS auth_providers;

ALTER TABLE applications
    DROP CONSTRAINT IF EXISTS applications_allowed_auth_methods_present_check,
    DROP COLUMN IF EXISTS allowed_auth_methods;

ALTER TABLE sessions
    DROP COLUMN IF EXISTS auth_provider,
    DROP COLUMN IF EXISTS auth_method;

DROP INDEX IF EXISTS users_email_unique_nonempty;

ALTER TABLE users
    ADD CONSTRAINT users_email_key UNIQUE (email),
    ADD CONSTRAINT users_email_present_check CHECK (char_length(btrim(email)) > 0);

ALTER TABLE users
    ALTER COLUMN email SET NOT NULL;
