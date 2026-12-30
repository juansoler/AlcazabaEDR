-- 013_predictive_protection.sql: Predictive Threat Radar & Reversible Mitigations

CREATE TABLE IF NOT EXISTS predictive_mitigations (
    id                  TEXT PRIMARY KEY,
    host_id             TEXT NOT NULL,
    action_kind         TEXT NOT NULL, -- vpatch_block | firewall_restrict | privilege_review | credential_rotate | isolate_host
    reason              TEXT NOT NULL,
    evidence_json       JSONB NOT NULL DEFAULT '[]'::jsonb,
    risk_reduced        DOUBLE PRECISION NOT NULL DEFAULT 0,
    operational_impact  TEXT NOT NULL DEFAULT 'low',
    ttl_seconds         INTEGER NOT NULL DEFAULT 86400,
    rollback_spec       TEXT NOT NULL,
    validation_status   TEXT NOT NULL DEFAULT 'pending', -- pending | validated | failed
    status              TEXT NOT NULL DEFAULT 'proposed', -- proposed | approved | active | rolled_back | expired
    human_approved      BOOLEAN NOT NULL DEFAULT FALSE,
    approved_by         TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ,
    rolled_back_at      TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_predictive_mitigations_status ON predictive_mitigations(status);
