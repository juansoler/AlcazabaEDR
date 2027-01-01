-- 016_apex_platform.sql: Multi-tenant MSSP, S-KQL SIEM rules, SOAR playbooks/runs,
-- Canary rollouts, ITDR risk profiles, and tamper-evident hash-chained audit log.

CREATE TABLE IF NOT EXISTS tenants (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    max_hosts       INTEGER NOT NULL DEFAULT 100,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS siem_saved_rules (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    query           TEXT NOT NULL,
    interval_sec    INTEGER NOT NULL DEFAULT 300,
    threshold       INTEGER NOT NULL DEFAULT 1,
    severity        TEXT NOT NULL DEFAULT 'medium',
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    last_hits       INTEGER NOT NULL DEFAULT 0,
    last_run_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS soar_playbooks (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    definition_json JSONB NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS soar_runs (
    run_id          TEXT PRIMARY KEY,
    playbook_id     TEXT NOT NULL,
    status          TEXT NOT NULL,
    dry_run         BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json    JSONB NOT NULL,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_soar_runs_started ON soar_runs(started_at DESC);

CREATE TABLE IF NOT EXISTS rollout_rings (
    host_id         TEXT PRIMARY KEY,
    ring            TEXT NOT NULL DEFAULT 'broad',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS identity_risk_profiles (
    user_id         TEXT PRIMARY KEY,
    risk_score      INTEGER NOT NULL DEFAULT 0,
    alerts_count    INTEGER NOT NULL DEFAULT 0,
    session_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_required    BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hash_chained_audit_log (
    seq             BIGSERIAL PRIMARY KEY,
    prev_hash       TEXT NOT NULL,
    entry_hash      TEXT NOT NULL UNIQUE,
    actor           TEXT NOT NULL,
    action          TEXT NOT NULL,
    resource        TEXT NOT NULL,
    detail          TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
