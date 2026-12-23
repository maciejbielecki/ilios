-- Staged agent updates. A build without a rollout is offered to all agents,
-- as before.
CREATE TABLE agent_rollouts (
    id                 uuid PRIMARY KEY,
    update_id          uuid NOT NULL UNIQUE REFERENCES agent_updates (id) ON DELETE CASCADE,
    state              text NOT NULL DEFAULT 'running' CHECK (state IN ('running', 'paused', 'stopped', 'aborted', 'done')),
    reason             text NOT NULL DEFAULT '',            -- why it was stopped
    test_agents        uuid[] NOT NULL DEFAULT '{}',
    test_system_id     uuid REFERENCES systems (id) ON DELETE SET NULL,
    has_test_group     boolean NOT NULL,                    -- stage 0 is the test group
    percents           smallint[] NOT NULL,                 -- the stages after it; the last one is 100
    stage              integer NOT NULL DEFAULT -1,         -- -1: not begun
    stage_started_at   timestamptz,
    soak_minutes       integer NOT NULL,
    max_failed_percent smallint NOT NULL,
    created_by         uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

-- Agents that the build is offered to.
CREATE TABLE agent_rollout_members (
    rollout_id             uuid NOT NULL REFERENCES agent_rollouts (id) ON DELETE CASCADE,
    agent_id               uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    stage                  integer NOT NULL,
    state                  text NOT NULL DEFAULT 'waiting'
        CHECK (state IN ('waiting', 'installing', 'updated', 'healthy', 'failed', 'silent')),
    detail                 text NOT NULL DEFAULT '',
    offered_at             timestamptz NOT NULL DEFAULT now(),
    started_at             timestamptz,                     -- first download
    updated_at             timestamptz,                     -- first reported the new version
    failed_modules_before  integer NOT NULL DEFAULT 0,
    retried                boolean NOT NULL DEFAULT false,  -- failed before an administrator continued the rollout
    PRIMARY KEY (rollout_id, agent_id)
);

-- What agents said about updates that did not work, latest per version.
CREATE TABLE agent_update_reports (
    agent_id    uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    version     text NOT NULL,
    action      text NOT NULL,
    detail      text NOT NULL DEFAULT '',
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, version)
);
