-- 010_attack_graph.sql: Attack Path Graph persistence

CREATE TABLE IF NOT EXISTS graph_nodes (
    id              TEXT PRIMARY KEY,
    kind            TEXT NOT NULL, -- internet | asset | service | vulnerability | identity | secret | control | crown_jewel
    label           TEXT NOT NULL,
    host_id         TEXT NOT NULL DEFAULT '',
    risk_score      DOUBLE PRECISION NOT NULL DEFAULT 0,
    is_entry_point  BOOLEAN NOT NULL DEFAULT FALSE,
    is_crown_jewel  BOOLEAN NOT NULL DEFAULT FALSE,
    metadata_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS graph_edges (
    id              TEXT PRIMARY KEY,
    from_id         TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    to_id           TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    relation        TEXT NOT NULL, -- exposes | runs_vuln | has_privilege | reads_secret | accesses | reaches | protected_by
    cost            DOUBLE PRECISION NOT NULL DEFAULT 1.0, -- lower = easier for attacker
    evidence        TEXT NOT NULL DEFAULT '',
    blocked_by      TEXT NOT NULL DEFAULT '',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_graph_edges_from ON graph_edges(from_id);
CREATE INDEX IF NOT EXISTS idx_graph_edges_to ON graph_edges(to_id);

CREATE TABLE IF NOT EXISTS attack_paths (
    id              TEXT PRIMARY KEY,
    entry_id        TEXT NOT NULL,
    target_id       TEXT NOT NULL,
    risk_score      DOUBLE PRECISION NOT NULL,
    hops_json       JSONB NOT NULL,
    chokepoint_id   TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'open', -- open | mitigated
    computed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
