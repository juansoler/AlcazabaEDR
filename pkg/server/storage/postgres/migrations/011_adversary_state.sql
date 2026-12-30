-- 011_adversary_state.sql: AI Adversary Behavior Detection & Kill-Chain State

CREATE TABLE IF NOT EXISTS authorized_scanners (
    id              TEXT PRIMARY KEY,
    cidr_or_id      TEXT NOT NULL UNIQUE,
    label           TEXT NOT NULL,
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS adversary_sessions (
    id              TEXT PRIMARY KEY,
    target_host_id  TEXT NOT NULL,
    phase           TEXT NOT NULL, -- recon | vuln_probe | exploit_attempt | execution | cred_access | persistence | lateral_movement
    risk_score      DOUBLE PRECISION NOT NULL DEFAULT 0,
    source_count    INTEGER NOT NULL DEFAULT 1,
    technique_count INTEGER NOT NULL DEFAULT 1,
    adaptive_pivots INTEGER NOT NULL DEFAULT 0,
    evidence_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_adversary_sessions_host ON adversary_sessions(target_host_id, last_seen_at DESC);
