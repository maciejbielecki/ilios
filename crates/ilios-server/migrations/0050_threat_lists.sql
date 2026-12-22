-- Threat lists downloaded on a schedule (off by default; no list is created here).

CREATE TABLE threat_lists (
    id              uuid PRIMARY KEY,
    name            text NOT NULL UNIQUE,
    source          text NOT NULL UNIQUE,                   -- threat_indicators.source of its entries
    url             text NOT NULL,                          -- may contain {secret}
    secret_enc      bytea,                                  -- sealed, replaces {secret} in the URL
    kind            text NOT NULL CHECK (kind IN ('ip', 'domain', 'sha256')),
    format          text NOT NULL DEFAULT 'text' CHECK (format IN ('text', 'csv')),
    csv_column      integer CHECK (csv_column BETWEEN 1 AND 100),
    severity        smallint NOT NULL DEFAULT 3 CHECK (severity BETWEEN 0 AND 4),
    description     text NOT NULL DEFAULT '',
    enabled         boolean NOT NULL DEFAULT false,
    interval_hours  integer NOT NULL DEFAULT 24 CHECK (interval_hours BETWEEN 1 AND 168),
    keep_days       integer NOT NULL DEFAULT 14 CHECK (keep_days BETWEEN 1 AND 365),
    max_entries     integer NOT NULL DEFAULT 200000 CHECK (max_entries BETWEEN 1 AND 500000),
    -- changes whenever a person changes what is downloaded; a download that was
    -- started before is then not stored
    revision        integer NOT NULL DEFAULT 1,
    -- the next answer may be much shorter than the stored list
    accept_shrink   boolean NOT NULL DEFAULT false,
    etag            text,
    last_modified   text,
    next_run_at     timestamptz NOT NULL DEFAULT now(),
    last_attempt_at timestamptz,
    last_success_at timestamptz,
    last_changed_at timestamptz,
    -- the entries are matched until then; every successful download moves it
    valid_until     timestamptz,
    last_result     text NOT NULL DEFAULT 'never' CHECK (last_result IN ('never', 'ok', 'unchanged', 'held', 'failed')),
    last_error      text NOT NULL DEFAULT '',
    failures        integer NOT NULL DEFAULT 0,             -- in a row
    entries         integer NOT NULL DEFAULT 0,
    last_counts     jsonb NOT NULL DEFAULT '{}',
    created_by      uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CHECK (format <> 'csv' OR csv_column IS NOT NULL)
);

-- NULL = entered by a person, imported or added by a remediation
ALTER TABLE threat_indicators ADD COLUMN list_id uuid REFERENCES threat_lists (id) ON DELETE CASCADE;
CREATE INDEX threat_indicators_list ON threat_indicators (list_id) WHERE list_id IS NOT NULL;
