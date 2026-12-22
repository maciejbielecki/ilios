-- Passkeys (WebAuthn credentials). `users.mfa_enabled` stays the one flag for
-- "this account needs a second factor": it is on while the account has an
-- authenticator app or a passkey.
CREATE TABLE passkeys (
    id            uuid PRIMARY KEY,
    user_id       uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name          text NOT NULL,
    credential_id bytea NOT NULL UNIQUE,
    public_key    bytea NOT NULL,                 -- COSE key as the authenticator sent it
    sign_count    bigint NOT NULL DEFAULT 0,      -- 0 = the authenticator does not count
    transports    text[] NOT NULL DEFAULT '{}',   -- hint for the browser
    rp_id         text NOT NULL,                  -- host name the passkey is bound to
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz
);
CREATE INDEX passkeys_user_idx ON passkeys (user_id);
