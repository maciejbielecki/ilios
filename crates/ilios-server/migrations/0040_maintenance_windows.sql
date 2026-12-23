-- Maintenance windows: planned work during which notifications about
-- incidents and silent computers of a scope are held back. Detection is not
-- affected.

CREATE TABLE maintenance_windows (
    id            uuid PRIMARY KEY,
    name          text NOT NULL,
    reason        text NOT NULL DEFAULT '',
    enabled       boolean NOT NULL DEFAULT true,
    scope_type    text NOT NULL CHECK (scope_type IN ('all', 'system', 'agent')),
    system_id     uuid REFERENCES systems (id) ON DELETE CASCADE,
    agent_id      uuid REFERENCES agents (id) ON DELETE CASCADE,
    -- either once ...
    starts_at     timestamptz,
    ends_at       timestamptz,
    -- ... or every week: local times, so that daylight saving does not move them
    weekdays      smallint[],                               -- 1 = Monday ... 7 = Sunday, day of the start
    start_time    time,
    end_time      time,                                     -- <= start_time: on the next day
    time_zone     text,
    hold_critical boolean NOT NULL DEFAULT false,           -- also hold back critical incidents
    created_by    uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CHECK ((scope_type = 'system') = (system_id IS NOT NULL) AND (scope_type = 'agent') = (agent_id IS NOT NULL)),
    CHECK ((num_nonnulls(starts_at, ends_at) = 2 AND num_nonnulls(weekdays, start_time, end_time, time_zone) = 0)
        OR (num_nonnulls(starts_at, ends_at) = 0 AND num_nonnulls(weekdays, start_time, end_time, time_zone) = 4))
);

-- The occurrence of w that contains t, else the next one; no row when it is over.
CREATE FUNCTION maintenance_occurrence(w maintenance_windows, t timestamptz)
RETURNS TABLE (starts_at timestamptz, ends_at timestamptz) LANGUAGE sql STABLE AS $$
    SELECT w.starts_at, w.ends_at WHERE w.weekdays IS NULL AND w.ends_at > t
    UNION ALL
    (SELECT CASE WHEN y.s < y.e THEN y.s ELSE y.e - y.len END, y.e
       FROM generate_series(-1, 8) AS d
      CROSS JOIN LATERAL (SELECT (t AT TIME ZONE w.time_zone)::date + d AS day,
                                 CASE WHEN w.end_time <= w.start_time THEN 1 ELSE 0 END AS over) x
      CROSS JOIN LATERAL (SELECT (x.day + w.start_time) AT TIME ZONE w.time_zone AS s,
                                 (x.day + x.over + w.end_time) AT TIME ZONE w.time_zone AS e,
                                 w.end_time - w.start_time + make_interval(days => x.over) AS len) y
      WHERE extract(isodow FROM x.day)::smallint = ANY (w.weekdays) AND y.e > t
      ORDER BY y.e LIMIT 1)
$$;

-- An occurrence that has begun. Open until its summary has been sent off.
CREATE TABLE maintenance_occurrences (
    id            uuid PRIMARY KEY,
    window_id     uuid REFERENCES maintenance_windows (id) ON DELETE SET NULL,
    name          text NOT NULL,
    scope_type    text NOT NULL,
    system_id     uuid,
    agent_id      uuid,
    hold_critical boolean NOT NULL,
    time_zone     text NOT NULL DEFAULT 'UTC',
    starts_at     timestamptz NOT NULL,
    ends_at       timestamptz NOT NULL,
    closed_at     timestamptz
);
CREATE INDEX maintenance_occurrences_open_idx ON maintenance_occurrences (ends_at) WHERE closed_at IS NULL;
CREATE INDEX maintenance_occurrences_window_idx ON maintenance_occurrences (window_id, starts_at DESC);

-- Notifications that were held back: what the summary at the end is made of.
CREATE TABLE maintenance_held (
    occurrence_id uuid NOT NULL REFERENCES maintenance_occurrences (id) ON DELETE CASCADE,
    trigger       text NOT NULL,
    subject_id    uuid NOT NULL,                            -- incident or agent
    severity      smallint NOT NULL,
    system_id     uuid,
    category      text NOT NULL DEFAULT '',
    held_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (occurrence_id, trigger, subject_id)
);
