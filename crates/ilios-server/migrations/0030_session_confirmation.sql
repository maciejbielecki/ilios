-- "Confirmed" state of a session: until this time the user counts as having
-- just proven who they are (password, and the second factor when enabled).
-- Set by a login and by POST /auth/confirm; managing users and creating API
-- tokens require it (403 `reauth_required` otherwise).
--
-- Existing sessions get NULL (= not confirmed): after the upgrade the first
-- such operation asks for the password once.
ALTER TABLE sessions ADD COLUMN confirmed_until timestamptz;
