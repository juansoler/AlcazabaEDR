CREATE TABLE IF NOT EXISTS host_hourly_baselines (
    host_id        TEXT NOT NULL,
    is_weekend     BOOLEAN NOT NULL,
    hour_of_day    INT NOT NULL,
    metric_name    TEXT NOT NULL,
    sample_count   INT NOT NULL DEFAULT 0,
    ewma_mean      DOUBLE PRECISION NOT NULL DEFAULT 0,
    ewma_variance  DOUBLE PRECISION NOT NULL DEFAULT 0,
    p95_estimate   DOUBLE PRECISION NOT NULL DEFAULT 0,
    updated_at     BIGINT NOT NULL,
    PRIMARY KEY (host_id, is_weekend, hour_of_day, metric_name)
);

CREATE TABLE IF NOT EXISTS host_process_lineage (
    host_id       TEXT NOT NULL,
    parent_image  TEXT NOT NULL,
    child_image   TEXT NOT NULL,
    seen_count    INT NOT NULL DEFAULT 1,
    first_seen    BIGINT NOT NULL,
    last_seen     BIGINT NOT NULL,
    PRIMARY KEY (host_id, parent_image, child_image)
);

CREATE TABLE IF NOT EXISTS host_known_binaries (
    host_id       TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    first_path    TEXT NOT NULL DEFAULT '',
    signer        TEXT NOT NULL DEFAULT '',
    signed_valid  BOOLEAN NOT NULL DEFAULT FALSE,
    seen_count    INT NOT NULL DEFAULT 1,
    first_seen    BIGINT NOT NULL,
    last_seen     BIGINT NOT NULL,
    PRIMARY KEY (host_id, sha256)
);
