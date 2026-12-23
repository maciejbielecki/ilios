-- Login through one OpenID Connect provider. Nothing here changes a login
-- until an administrator enters a provider and switches it on.
CREATE TABLE oidc_provider (
    id                  smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled             boolean NOT NULL DEFAULT false,
    name                text NOT NULL,                    -- shown on the login page
    issuer              text NOT NULL,
    client_id           text NOT NULL,
    client_secret_enc   bytea,                            -- sealed together with the issuer
    ca_pem              text,                             -- instead of the public certificate authorities
    scopes              text NOT NULL,
    groups_claim        text NOT NULL,
    role_mapping        jsonb NOT NULL DEFAULT '[]',      -- [{"group": ..., "role": ...}]
    auto_create         text NOT NULL DEFAULT 'off' CHECK (auto_create IN ('off', 'mapped', 'all')),
    trusted_mfa         text[] NOT NULL DEFAULT '{}',     -- values of amr/acr that count as a second factor
    password_for_linked boolean NOT NULL DEFAULT true,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

-- A person at the provider is `sub` of `issuer`; names and addresses can change hands.
CREATE TABLE oidc_identities (
    user_id            uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    issuer             text NOT NULL,
    subject            text NOT NULL,
    label              text NOT NULL DEFAULT '',          -- for display only
    role_from_provider boolean NOT NULL DEFAULT false,    -- account made by the provider, role follows its groups
    created_at         timestamptz NOT NULL DEFAULT now(),
    last_login_at      timestamptz,
    UNIQUE (issuer, subject)
);

ALTER TABLE sessions
    ADD COLUMN provider_mfa    boolean NOT NULL DEFAULT false, -- the provider checked a second factor
    ADD COLUMN sso_fresh_until timestamptz;                    -- a fresh login there stands in for the password until then
