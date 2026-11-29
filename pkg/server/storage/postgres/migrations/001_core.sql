-- 001_core: the metadata that is not telemetry.
--
-- Events and alerts live in ClickHouse. PostgreSQL holds the small,
-- relational metadata of the deployment; the first one is the agent
-- registry, which until now only existed in the memory of the server and
-- was lost on every restart.

CREATE TABLE agents (
    host_id           TEXT PRIMARY KEY,
    hostname          TEXT NOT NULL DEFAULT '',
    os                TEXT NOT NULL DEFAULT '',
    arch              TEXT NOT NULL DEFAULT '',
    version           TEXT NOT NULL DEFAULT '',
    ip                TEXT NOT NULL DEFAULT '',
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_heartbeat_at TIMESTAMPTZ
);
