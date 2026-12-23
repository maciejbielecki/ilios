-- What an agent's own configuration says about installing updates. NULL: an
-- agent of a version that does not report it, or one that has not connected.
ALTER TABLE agents ADD COLUMN update_enabled boolean;
ALTER TABLE agents ADD COLUMN update_packages_allowed boolean;

-- 'manual': the computer cannot update itself, somebody has to install the build there.
ALTER TABLE agent_rollout_members DROP CONSTRAINT agent_rollout_members_state_check;
ALTER TABLE agent_rollout_members ADD CONSTRAINT agent_rollout_members_state_check
    CHECK (state IN ('waiting', 'installing', 'updated', 'healthy', 'failed', 'silent', 'manual'));
