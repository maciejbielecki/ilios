-- Computers that the current stage of a rollout waits for
-- ([{agent_id, name, online}]), and whether a long wait was reported.
ALTER TABLE agent_rollouts
    ADD COLUMN waiting_for      jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN waiting_reported boolean NOT NULL DEFAULT false;
