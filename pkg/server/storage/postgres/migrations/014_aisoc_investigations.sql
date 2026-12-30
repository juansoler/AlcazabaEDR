-- 014_aisoc_investigations.sql: Multi-Agent AI SOC Investigation Records & Audit

CREATE TABLE IF NOT EXISTS aisoc_investigations (
    id                  TEXT PRIMARY KEY,
    subject_id          TEXT NOT NULL,
    mode                TEXT NOT NULL, -- deterministic_offline | local_llm
    summary             TEXT NOT NULL,
    prompt_inj_blocked  INTEGER NOT NULL DEFAULT 0,
    hallucinations_drop INTEGER NOT NULL DEFAULT 0,
    agents_json         JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_refs_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommendations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_aisoc_investigations_time ON aisoc_investigations(created_at DESC);
