CREATE TABLE IF NOT EXISTS maintenance_windows (
    id               TEXT PRIMARY KEY,
    host_id          TEXT NOT NULL,
    name             TEXT NOT NULL,
    process_path     TEXT NOT NULL,
    expected_sha256  TEXT NOT NULL DEFAULT '',
    expected_signer  TEXT NOT NULL DEFAULT '',
    user_account     TEXT NOT NULL DEFAULT '',
    allowed_paths    JSONB NOT NULL DEFAULT '[]'::jsonb,
    max_cpu_percent  DOUBLE PRECISION NOT NULL DEFAULT 0,
    max_disk_mbps    DOUBLE PRECISION NOT NULL DEFAULT 0,
    starts_at        BIGINT NOT NULL DEFAULT 0,
    ends_at          BIGINT NOT NULL DEFAULT 0,
    cron_expr        TEXT NOT NULL DEFAULT '',
    duration_minutes INT NOT NULL DEFAULT 0,
    created_by       TEXT NOT NULL DEFAULT '',
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    created_at       BIGINT NOT NULL,
    revoked_at       BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_mw_host_active
    ON maintenance_windows (host_id, enabled, ends_at);
