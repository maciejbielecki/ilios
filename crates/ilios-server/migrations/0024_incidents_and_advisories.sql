-- Latest detection of an incident (server time): activity after a quiet
-- period is notified again. NULL = none since this version was installed.
ALTER TABLE incidents ADD COLUMN last_detection_at timestamptz;

-- Every package an advisory affects, lowercase, for an indexed lookup.
ALTER TABLE vulnerability_advisories ADD COLUMN package_names text[] NOT NULL DEFAULT '{}';
UPDATE vulnerability_advisories v SET package_names = ARRAY(
    SELECT DISTINCT n FROM (
        SELECT lower(v.package) AS n
        UNION ALL
        SELECT lower(a ->> 'name') FROM jsonb_array_elements(CASE jsonb_typeof(v.affected) WHEN 'array' THEN v.affected ELSE '[]' END) a
    ) x WHERE n <> '');
CREATE INDEX vulnerability_advisories_names_idx ON vulnerability_advisories USING gin (package_names);
