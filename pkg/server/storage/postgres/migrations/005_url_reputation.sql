CREATE TABLE IF NOT EXISTS url_verdicts (
    url_hash       TEXT PRIMARY KEY,
    normalized_url TEXT NOT NULL,
    domain         TEXT NOT NULL,
    score          INTEGER NOT NULL DEFAULT 0,
    risk_level     TEXT NOT NULL,
    verdict        TEXT NOT NULL,
    confidence     DOUBLE PRECISION NOT NULL DEFAULT 0,
    sources_json   TEXT NOT NULL DEFAULT '[]',
    factors_json   TEXT NOT NULL DEFAULT '[]',
    checked_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at     TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_url_verdicts_domain ON url_verdicts (domain);
CREATE INDEX IF NOT EXISTS idx_url_verdicts_expires_at ON url_verdicts (expires_at);
