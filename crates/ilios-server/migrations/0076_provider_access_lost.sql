-- The groups at the login provider no longer give this account access: it
-- cannot log in by any means until they do again or an administrator decides.
ALTER TABLE oidc_identities ADD COLUMN access_lost_at timestamptz;
