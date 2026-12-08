CREATE TABLE IF NOT EXISTS hash_verdicts (
    sha256     TEXT PRIMARY KEY,
    verdict    TEXT NOT NULL,
    source     TEXT NOT NULL,
    detections INTEGER NOT NULL DEFAULT 0,
    total      INTEGER NOT NULL DEFAULT 0,
    family     TEXT NOT NULL DEFAULT '',
    checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hash_verdicts_expires_at ON hash_verdicts (expires_at);
