-- The periodic summary: one schedule for the whole server, off by default.
CREATE TABLE summary_schedule (
    only_row      boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    enabled       boolean NOT NULL DEFAULT false,
    frequency     text NOT NULL DEFAULT 'daily' CHECK (frequency IN ('daily', 'weekly')),
    weekday       smallint NOT NULL DEFAULT 1 CHECK (weekday BETWEEN 1 AND 7),       -- 1 = Monday; weekly only
    hour          smallint NOT NULL DEFAULT 8 CHECK (hour BETWEEN 0 AND 23),
    time_zone     text NOT NULL DEFAULT 'UTC',
    channel_ids   uuid[] NOT NULL DEFAULT '{}',
    -- due times up to here are settled (sent, or passed before the schedule was made)
    settled_until timestamptz NOT NULL DEFAULT now(),
    -- end of the last period reported; NULL: none since it was switched on
    period_end    timestamptz,
    updated_by    uuid REFERENCES users (id) ON DELETE SET NULL,
    updated_at    timestamptz NOT NULL DEFAULT now()
);
INSERT INTO summary_schedule DEFAULT VALUES;

-- Package that the agent installs its updates from ('binary', 'msi', ...), as
-- of its last CheckUpdate; NULL until it has asked.
ALTER TABLE agents ADD COLUMN update_package text;
