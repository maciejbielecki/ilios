-- Scheduled download of OSV advisories (off by default).

-- "modified" of the stored advisory: an unchanged one is not stored again.
-- NULL for advisories imported before this column existed.
ALTER TABLE vulnerability_advisories ADD COLUMN modified_at timestamptz;

CREATE TABLE osv_sync (
    only_row        boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    enabled         boolean NOT NULL DEFAULT false,
    base_url        text NOT NULL DEFAULT 'https://storage.googleapis.com/osv-vulnerabilities',
    interval_hours  integer NOT NULL DEFAULT 24 CHECK (interval_hours BETWEEN 1 AND 168),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
INSERT INTO osv_sync DEFAULT VALUES;

CREATE TABLE osv_ecosystems (
    ecosystem       text PRIMARY KEY,
    revision        integer NOT NULL DEFAULT 1,             -- see threat_lists.revision
    etag            text,                                   -- of all.zip
    -- newest change that has been stored; NULL = the whole archive is needed
    changed_until   timestamptz,
    next_run_at     timestamptz NOT NULL DEFAULT now(),
    last_attempt_at timestamptz,
    last_success_at timestamptz,
    last_changed_at timestamptz,
    last_result     text NOT NULL DEFAULT 'never' CHECK (last_result IN ('never', 'ok', 'unchanged', 'failed')),
    last_error      text NOT NULL DEFAULT '',
    last_counts     jsonb NOT NULL DEFAULT '{}',
    failures        integer NOT NULL DEFAULT 0
);
