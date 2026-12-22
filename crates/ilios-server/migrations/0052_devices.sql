-- Devices without an agent (routers, firewalls, NAS) that send syslog messages.
--
-- A device is a row of `agents` of another kind, so that events, detections,
-- incidents and suppressions refer to it like to any other source. It has no
-- certificate and never connects as an agent. Whatever lists, counts or
-- updates agents must say `kind = 'agent'`.
ALTER TABLE agents ADD COLUMN kind text NOT NULL DEFAULT 'agent' CHECK (kind IN ('agent', 'device'));

CREATE TABLE devices (
    id              uuid PRIMARY KEY REFERENCES agents (id) ON DELETE CASCADE,
    address         text NOT NULL UNIQUE,                   -- an address, or a network as address/prefix
    description     text NOT NULL DEFAULT '',
    -- report the device when nothing arrived for so long; NULL = never
    silence_minutes integer CHECK (silence_minutes BETWEEN 5 AND 10080),
    max_per_minute  integer NOT NULL DEFAULT 6000 CHECK (max_per_minute BETWEEN 1 AND 60000)
);
