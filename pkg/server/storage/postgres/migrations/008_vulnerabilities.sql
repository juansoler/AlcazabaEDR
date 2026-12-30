-- 008_vulnerabilities.sql: Predictive Vulnerability Early Warning & Contextual Exposure Store

CREATE TABLE IF NOT EXISTS vuln_intelligence (
    cve_id              TEXT PRIMARY KEY,
    source              TEXT NOT NULL,
    vendor              TEXT NOT NULL DEFAULT '',
    product             TEXT NOT NULL DEFAULT '',
    title               TEXT NOT NULL DEFAULT '',
    description         TEXT NOT NULL DEFAULT '',
    cvss_score          DOUBLE PRECISION NOT NULL DEFAULT 0,
    epss_score          DOUBLE PRECISION NOT NULL DEFAULT 0,
    epss_percentile     DOUBLE PRECISION NOT NULL DEFAULT 0,
    is_kev              BOOLEAN NOT NULL DEFAULT FALSE,
    ransomware_linked   BOOLEAN NOT NULL DEFAULT FALSE,
    exploit_public      BOOLEAN NOT NULL DEFAULT FALSE,
    active_campaign     BOOLEAN NOT NULL DEFAULT FALSE,
    published_at        TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS host_exposures (
    id                  TEXT PRIMARY KEY,
    host_id             TEXT NOT NULL,
    package_name        TEXT NOT NULL,
    package_version     TEXT NOT NULL,
    fixed_version       TEXT NOT NULL DEFAULT '',
    ecosystem           TEXT NOT NULL DEFAULT '',
    cve_id              TEXT NOT NULL,
    is_running          BOOLEAN NOT NULL DEFAULT FALSE,
    is_exposed          BOOLEAN NOT NULL DEFAULT FALSE,
    exposed_port        INTEGER NOT NULL DEFAULT 0,
    privilege_level     TEXT NOT NULL DEFAULT 'user',
    has_secrets         BOOLEAN NOT NULL DEFAULT FALSE,
    asset_criticality   DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    compensating_ctrl   TEXT NOT NULL DEFAULT '',
    ces_score           DOUBLE PRECISION NOT NULL DEFAULT 0,
    severity            TEXT NOT NULL DEFAULT 'medium',
    status              TEXT NOT NULL DEFAULT 'open', -- open | mitigated | shielded | fixed | accepted_risk
    evidence_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_verified_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at         TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_host_exposures_host_status ON host_exposures(host_id, status);
CREATE INDEX IF NOT EXISTS idx_host_exposures_cve ON host_exposures(cve_id);
CREATE INDEX IF NOT EXISTS idx_host_exposures_ces ON host_exposures(ces_score DESC);

CREATE TABLE IF NOT EXISTS patch_diff_signals (
    id                  TEXT PRIMARY KEY,
    ecosystem           TEXT NOT NULL,
    package_name        TEXT NOT NULL,
    from_version        TEXT NOT NULL DEFAULT '',
    to_version          TEXT NOT NULL DEFAULT '',
    security_commit_url TEXT NOT NULL DEFAULT '',
    pattern             TEXT NOT NULL DEFAULT '',
    summary             TEXT NOT NULL DEFAULT '',
    confidence          DOUBLE PRECISION NOT NULL DEFAULT 0,
    detected_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
