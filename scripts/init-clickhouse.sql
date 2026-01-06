CREATE DATABASE IF NOT EXISTS sentinel;

CREATE TABLE IF NOT EXISTS sentinel.events (
    event_id String,
    timestamp DateTime,
    received_at DateTime,
    event_type String,
    host_id String,
    hostname String,
    agent_version String,
    process_pid UInt32,
    process_name String,
    process_path String,
    process_cmdline String,
    process_hash String,
    network_direction String,
    network_source_ip String,
    network_source_port UInt32,
    network_dest_ip String,
    network_dest_port UInt32,
    network_protocol String,
    cpu_percent Float64,
    memory_rss UInt64,
    risk_score UInt32,
    rule_matches Array(String)
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (event_type, host_id, timestamp);

CREATE TABLE IF NOT EXISTS sentinel.alerts (
    alert_id String,
    timestamp DateTime,
    severity String,
    title String,
    description String,
    host_id String,
    evidence Array(String),
    risk_score UInt32,
    status String,
    acknowledged_at DateTime,
    acknowledged_by String
) ENGINE = MergeTree()
ORDER BY (severity, timestamp);

CREATE TABLE IF NOT EXISTS sentinel.quarantine (
    file_id String,
    original_path String,
    quarantined_path String,
    file_hash String,
    timestamp DateTime,
    reason String,
    size UInt64,
    owner String
) ENGINE = MergeTree()
ORDER BY (timestamp, file_hash);
