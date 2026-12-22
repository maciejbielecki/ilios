-- Whether a provider that is not marked local may be reached at a loopback or
-- private address. Only an administrator (permission `ai:egress`) can save such
-- an address; without the marker the address is checked again before every
-- request, so a host name cannot be moved into the network afterwards.
--
-- Upgrade behaviour: existing rows keep working (true). The marker is written
-- again whenever the base URL of a provider changes.
ALTER TABLE llm_providers ADD COLUMN private_allowed boolean NOT NULL DEFAULT true;
