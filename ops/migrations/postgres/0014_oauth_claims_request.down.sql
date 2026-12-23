ALTER TABLE authorization_codes DROP COLUMN IF EXISTS claims;
ALTER TABLE oauth_authorize_requests DROP COLUMN IF EXISTS claims;
