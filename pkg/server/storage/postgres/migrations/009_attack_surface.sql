-- 009_attack_surface.sql: Attack Surface Intelligence, Drift, Secret Exposure Metadata & AI Agent/MCP Inventory

CREATE TABLE IF NOT EXISTS surface_snapshots (
    id              TEXT PRIMARY KEY,
    host_id         TEXT NOT NULL,
    captured_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    snapshot_json   JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_surface_snapshots_host_time ON surface_snapshots(host_id, captured_at DESC);

CREATE TABLE IF NOT EXISTS surface_drift_events (
    id              TEXT PRIMARY KEY,
    host_id         TEXT NOT NULL,
    drift_type      TEXT NOT NULL, -- new_port | closed_port | new_secret_exposure | new_cert | new_mcp_server | new_shadow_software | new_privileged_account
    severity        TEXT NOT NULL,
    summary         TEXT NOT NULL,
    detail_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    detected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_surface_drift_host_time ON surface_drift_events(host_id, detected_at DESC);

CREATE TABLE IF NOT EXISTS secret_exposure_findings (
    id              TEXT PRIMARY KEY,
    host_id         TEXT NOT NULL,
    file_path       TEXT NOT NULL,
    secret_kind     TEXT NOT NULL, -- dotenv | ssh_private_key | aws_credentials | kubeconfig | token_config
    sha256_prefix   TEXT NOT NULL, -- non-reversible metadata fingerprint only; NEVER stores secret value
    file_mode       TEXT NOT NULL DEFAULT '',
    owner_name      TEXT NOT NULL DEFAULT '',
    world_readable  BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_secret_exposure_host ON secret_exposure_findings(host_id);

CREATE TABLE IF NOT EXISTS ai_agent_mcp_inventory (
    id              TEXT PRIMARY KEY,
    host_id         TEXT NOT NULL,
    name            TEXT NOT NULL,
    kind            TEXT NOT NULL, -- mcp_server | ai_agent_process | agent_config
    endpoint_or_cmd TEXT NOT NULL DEFAULT '',
    config_path     TEXT NOT NULL DEFAULT '',
    risk_flags      JSONB NOT NULL DEFAULT '[]'::jsonb,
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ai_agent_mcp_host ON ai_agent_mcp_inventory(host_id);
