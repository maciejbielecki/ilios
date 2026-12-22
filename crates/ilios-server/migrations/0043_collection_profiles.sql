-- Collection profiles: a named set of module settings below the individual
-- ones (src/agents/profiles.rs). `config` is what the profile contained when
-- it was applied, so that an upgrade of the server changes no computer.
CREATE TABLE collection_profiles (
    id          uuid PRIMARY KEY,
    scope_type  text NOT NULL CHECK (scope_type IN ('global', 'system', 'agent')),
    system_id   uuid REFERENCES systems(id) ON DELETE CASCADE,
    agent_id    uuid REFERENCES agents(id) ON DELETE CASCADE,
    profile     text NOT NULL,
    version     integer NOT NULL,
    config      jsonb NOT NULL,
    applied_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    applied_at  timestamptz NOT NULL DEFAULT now(),
    CHECK ((scope_type = 'system') = (system_id IS NOT NULL) AND (scope_type = 'agent') = (agent_id IS NOT NULL))
);
CREATE UNIQUE INDEX collection_profiles_scope_idx
    ON collection_profiles (scope_type, coalesce(system_id, agent_id, '00000000-0000-0000-0000-000000000000'::uuid));
