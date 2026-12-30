-- 012_deception.sql: Deception Intelligence Mesh decoys & interactions

CREATE TABLE IF NOT EXISTS deception_decoys (
    id              TEXT PRIMARY KEY,
    host_id         TEXT NOT NULL,
    decoy_kind      TEXT NOT NULL, -- dotenv_honeytoken | aws_honeytoken | ssh_key_decoy | ransom_canary
    path            TEXT NOT NULL,
    token_id        TEXT NOT NULL, -- synthetic HMAC tracking tag; NEVER a real credential
    status          TEXT NOT NULL DEFAULT 'active', -- active | triggered | removed
    deployed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    removed_at      TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS deception_interactions (
    id              TEXT PRIMARY KEY,
    decoy_id        TEXT NOT NULL REFERENCES deception_decoys(id) ON DELETE CASCADE,
    host_id         TEXT NOT NULL,
    process_name    TEXT NOT NULL DEFAULT '',
    pid             INTEGER NOT NULL DEFAULT 0,
    username        TEXT NOT NULL DEFAULT '',
    action          TEXT NOT NULL, -- read | modify | delete | rename
    evidence_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
