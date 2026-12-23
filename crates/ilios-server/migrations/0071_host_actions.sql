-- Host actions carried out by agents (docs/security/SECURITY.md, section 13).

-- What agent.toml on the computer allows (ilios_core::response::ResponseSettings).
-- NULL: an agent that does not report it.
ALTER TABLE agents ADD COLUMN response_settings jsonb;

-- Signed orders. `document` holds the exact bytes the signature covers.
CREATE TABLE response_orders (
    id             uuid PRIMARY KEY,
    remediation_id uuid NOT NULL UNIQUE REFERENCES remediation_actions (id) ON DELETE CASCADE,
    agent_id       uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    action         text NOT NULL CHECK (action IN ('isolate_host', 'release_host', 'stop_process')),
    document       bytea NOT NULL,
    signature      text NOT NULL,
    state          text NOT NULL DEFAULT 'waiting'
        CHECK (state IN ('waiting', 'running', 'executed', 'refused', 'failed', 'expired')),
    detail         text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    -- first answer to the agent that contained it
    delivered_at   timestamptz,
    finished_at    timestamptz,
    -- isolate_host: when the isolation has ended, and why
    released_at    timestamptz,
    released_reason text
);
-- One open order of a kind for a computer.
CREATE UNIQUE INDEX response_orders_open_idx ON response_orders (agent_id, action) WHERE state IN ('waiting', 'running');
CREATE INDEX response_orders_agent_idx ON response_orders (agent_id, created_at DESC);
