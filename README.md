# Sentinel EDR

Endpoint Detection and Response (EDR) system with real-time monitoring and threat detection.

## Architecture

- **Agent**: Windows/Linux agents collect process and network events with native
  APIs (Toolhelp/PEB/IP Helper on Windows, `/proc`/`ss`/`netstat` on Linux), hash
  the executable images (SHA-256, cached per file identity) and resolve parent
  processes (never trusting a recycled PID)
- **Server**: gRPC server with mTLS, ClickHouse storage, in-house Sigma detection,
  heuristic scoring pipeline and alert storage
- **Metadata store**: PostgreSQL (agent registry, threat intel cache, rule bundles)
  required when `POSTGRES_DSN` is set; the server runs in explicit development mode
  without it otherwise
- **UI**: React dashboard with alerts and agent management

## Features

- ✅ Real-time event collection (process, network, resources, hashes)
- ✅ Sigma detection engine (in-house evaluator over a corpus of ~3,100 rules)
- ✅ Heuristic scoring pipeline (explainable factors, baselines, deduplication)
- ✅ Optional threat intelligence for the addresses behind alerts (off by default)
- ✅ Secure mTLS communication between agents and server
- ✅ ClickHouse for high-performance event storage
- ✅ PostgreSQL for the metadata store (agent registry)
- ✅ Automated alert generation (Sigma rules plus pipeline scoring)
- ✅ Docker containerization for easy deployment

## Quick Start

```bash
# Start all services
docker-compose up -d

# Check server status
curl http://localhost:8080/health

# Access dashboard
http://localhost:3002
```

The compose stack starts ClickHouse, PostgreSQL and the server: the server
connects to PostgreSQL, applies its embedded migrations and registers the
agents there; ClickHouse receives events and alerts.

## Deploy Agents (one-liner)

Open the **Desplegar** tab in the dashboard and copy the generated command.
The agent downloads, installs (service/scheduled task), and **enrolls
automatically** on first connect.

The installers verify the SHA256 of every downloaded binary against the
checksum published by the server (`GET /api/v1/deploy/checksums`) before
installing it; a mismatch aborts the installation.

**Windows** (elevated PowerShell):

```powershell
irm "http://<server>:8080/api/v1/deploy/agent.ps1?api_key=<KEY>" | iex
```

**Linux** (root/sudo, systemd):

```bash
curl -fsSL "http://<server>:8080/api/v1/deploy/agent.sh?api_key=<KEY>" | sudo bash
```

What the installers do:

1. Download the agent binary from `/api/v1/deploy/download/<platform>`
2. Download the mTLS certificates (`ca.crt`, `agent.crt`, `agent.key`)
3. Persist config (`SENTINEL_SERVER`, `SENTINEL_CERT_DIR`)
4. Register and start a service (Scheduled Task on Windows, systemd on Linux)

The Docker image already bundles both agent binaries. For local development,
build them into `deploy/` with:

```bash
make build-deploy
```

Agent runtime configuration (set automatically by the installers):

| Variable | Default | Description |
|----------|---------|-------------|
| SENTINEL_SERVER | 127.0.0.1:50051 | Server gRPC address |
| SENTINEL_CERT_DIR | certs | Directory with agent mTLS certs |

## Services

- **Server**: http://localhost:8080 (REST API) + gRPC on :50051
- **Dashboard**: http://localhost:3002
- **ClickHouse**: http://localhost:8123 (Web UI) + :9000 (native protocol)
- **PostgreSQL**: localhost:5432 (metadata store: agent registry)

## API Endpoints

All `/api/v1/*` endpoints require authentication via the `X-API-Key` header
(see [Configuration](#configuration)). `/health` is open.

- `GET /health` - Health check (no auth)
- `GET /api/v1/stats` - System statistics
- `GET /api/v1/agents` - Connected agents
- `GET /api/v1/events` - Recent events
- `GET /api/v1/alerts` - Security alerts
- `GET /api/v1/quarantine` - Quarantined files
- `GET /api/v1/allowlist` - Allowlist entries
- `WS /api/v1/ws/alerts` - Real-time alerts (uses `?api_key=` query param)

## Security Features

- **mTLS Authentication**: All agent-server communication encrypted
- **TLS by default**: the agent refuses to connect to a server without TLS
  unless `SENTINEL_INSECURE=true` is set explicitly
- **Pipeline defaults**: destructive actions disabled, approval required

## Phase 0 Status

Phase 0 (base of events, detection and persistence) is implemented:

- **Single ingestion path**: the gRPC bidirectional `Stream`, the one-way
  `SendEvents` and the HTTP `POST /api/v1/events` all run through the same
  normalizer → pipeline → detection → persist → broadcast path. There is no
  second implementation left.
- **Canonical normalization**: one canonical form per event type before the
  engines see it, so Sigma selectors, heuristic factors and hashes are always
  evaluated over the same values.
- **Real persistence**: events and alerts in ClickHouse; the agent registry in
  PostgreSQL (required via `POSTGRES_DSN`, explicit development mode otherwise).
- **Real detection**: the built-in Sigma rules are loaded and evaluated (the
  first ones fire, e.g. `edr-007` credential theft); alerts are persisted before
  they are broadcast, deduplicated per rule/host/event.
- **Real file hashes**: SHA-256 per executable image with a cache keyed by file
  identity (size + mtime), bounded in size and entries; the digest is only the
  digest of a stable file.

Phase 1 (ThreatFox IOC feeds, YARA file scanning, ransomware detection,
additional Sigma governance) builds on top of this base. This is implemented:

- **ThreatFox IOC matching by file hash**: a background refresh loop keeps the
  ThreatFox indicator cache fresh; the detection path only reads the cache, so
  a slow or failing feed never blocks event ingestion. Alerts carry
  `Source = threatfox`, `IOCType = file`, `IOCValue = hash`,
  `RuleID = threatfox/<ioc_id>` and `DetectionMethod = ioc`; no response action
  is taken from an IOC hit alone — it goes through the same human approval
  path as every other action.
- **Configuration**: set `THREATFOX_ENABLED=true` (default off),
  `THREATFOX_REFRESH` (default `1h`), `THREATFOX_URL` for a mirror. See
  `.env.example`.
- **IP reputation**: AbuseIPDB, GreyNoise and AlienVault OTX are asked about
  the public addresses behind alerts.
- **File hash reputation**: CIRCL hashlookup, MalwareBazaar and VirusTotal are
  asked about the SHA-256 of executables and of the files that appear in the
  agent's watched drop folders.
- **Closed-loop response**: the agent reports the outcome of every action, the
  dashboard shows it, and the alert is marked `mitigated` when containment
  succeeded. Alerts can be resolved or dismissed, also in bulk.
- **Notifications**: a dialog on the endpoint and an email for high and
  critical alerts.

Still open from Phase 1:

- **YARA file scanning**: the server builds a bundle with the rules in
  `rules/yara`, `rules/windows` and `rules/linux` and serves it, optionally
  signed, but no agent downloads or scans it yet.

## Technology Stack

- **Agent**: Go (gRPC, Windows API, Linux syscalls)
- **Server**: Go (Gin, gRPC, ClickHouse, PostgreSQL, Sigma detection)
- **Database**: ClickHouse (events and alerts) + PostgreSQL (metadata store)
- **UI**: Next.js, React, TypeScript, Tailwind CSS
- **Container**: Docker Compose

## Development

```bash
# Build all components
make build

# Run tests
make test

# Run the server tests with the race detector
make test-race

# Lint code
make lint

# Generate certificates
go run scripts/generate_certs.go
```

## CI/CD and Releases

GitHub Actions builds and tests every push to `main` (`.github/workflows/ci.yml`).
The workflow runs gofmt, `go vet`, the unit tests (including `-race` for the
server packages), cross-compiles the agent and the server, and builds the UI
and Docker images.

To publish a release, push a semver tag:

```bash
git tag v1.0.0 && git push origin v1.0.0
```

The release workflow (`.github/workflows/release.yml`) then cross-compiles the
agent, the server and the attack simulator, generates SHA256 checksums, pushes
the server image to `ghcr.io/<owner>/alcazabaedr-server:<version>` and creates
a GitHub Release.

## Detection Rules

The server evaluates detection rules from the corpus in `rules/sigma`
(~3,100 Sigma rules, more than 1,300 of them process-creation detections for
the Windows fleet). It uses an in-house Sigma evaluator:

- Conditions (`and`, `or`, `not`, parentheses, `1 of`, `all of`, quantifiers)
  are parsed once at load time and compiled, not per event.
- Field modifiers supported include `|endswith`, `|contains`, `|startswith`,
  `|all`, `|re`, `|cidr`, `|base64offset`, `|windash` and numeric comparisons.
- Rules whose conditions use unsupported constructs are skipped and reported,
  so they are never evaluated incorrectly.

The `.yar` files under `rules/yara/` are file-content rules and are not
evaluated yet: they need a real YARA scanner plus file collection.

The rules in `rules/sigma` follow SigmaHQ Detection Rule Language 1.1; the
subset the evaluator implements covers the common selectors used by that
corpus.

## Architecture Diagram

```
Agent (mTLS) → Server → Sigma Engine → Pipeline → Alerts → Dashboard
       ↓              ↓             ↓              ↓
    Events       ClickHouse    Scoring          ClickHouse   UI
```

## Configuration

### Environment Variables
| Variable | Default | Description |
|----------|---------|-------------|
| GRPC_PORT | 50051 | gRPC listening port |
| HTTP_PORT | 8080 | HTTP API port |
| SENTINEL_API_KEY | change-me | API key for HTTP/WebSocket auth. Set strongly in production |
| GRPC_INSECURE | false | Set `true` to run gRPC without mTLS (dev only) |
| SENTINEL_INSECURE | false | Set `true` to run the agent without TLS (dev only) |
| CLICKHOUSE_DSN | tcp://clickhouse:9000?... | ClickHouse connection |
| POSTGRES_DSN | - | PostgreSQL DSN (agent registry and file hash verdicts). Empty = explicit development mode without persistence |
| POSTGRES_MAX_CONNS | 10 | PostgreSQL pool size |
| SENTINEL_EVENT_TIMEOUT | 5s | Event processing timeout |
| SENTINEL_MAX_HASH_BYTES | 134217728 | Max executable image size to hash (128 MB) |
| SENTINEL_HASH_CACHE_ENTRIES | 4096 | Bounded in-memory hash cache size |
| CORS_ORIGINS | http://localhost:3002,... | Allowed origins (HTTP + WebSocket) |
| MTLS_CERT_DIR | certs | Directory with server.crt/server.key/ca.crt |
| NEXT_PUBLIC_API_KEY | - | UI: same value as SENTINEL_API_KEY |
| SIGMA_RULES_PATH | rules/sigma | Sigma rules directory |
| DEPLOY_DIR | deploy | Agent binaries served by the deploy API |
| ABUSEIPDB_API_KEY | - | Threat intel: enables AbuseIPDB for the addresses behind alerts |
| GREYNOISE_API_KEY | - | Threat intel: enables GreyNoise (free tier: 50 lookups a week) |
| ALIENVAULT_OTX_ENABLED | false | Threat intel: `true` enables AlienVault OTX |
| ALIENVAULT_OTX_API_KEY | - | Optional, raises the OTX rate limit |
| THREATFOX_ENABLED | false | File-hash IOC feed from ThreatFox. No data leaves the server |
| THREATFOX_REFRESH | 1h | How often the ThreatFox feed is refreshed |
| THREATFOX_URL | https://threatfox-api.abuse.ch/api/v1/ | Feed endpoint, for mirrors |
| ABUSECH_AUTH_KEY | - | abuse.ch Auth-Key: raises the ThreatFox rate limit and enables MalwareBazaar |
| HASH_REPUTATION_ENABLED | false | File hash reputation: asks about the SHA-256 of executables and dropped files |
| CIRCL_HASHLOOKUP_ENABLED | true | Ask CIRCL hashlookup (no key needed) |
| VIRUSTOTAL_API_KEY | - | Enables VirusTotal as a reputation provider |
| KNOWN_GOOD_HASHES_FILE | - | File with known-good SHA-256 hashes that are never looked up |
| SMTP_HOST, SMTP_FROM, SMTP_TO | - | All three enable email notifications for high and critical alerts |
| SENTINEL_POLICY_FILE | - | YAML response policies. A match is only logged; no action is dispatched |
| SENTINEL_SIGNING_KEY | - | Ed25519 private key (hex) that signs the YARA rule bundle. Nothing verifies it yet |
| SENTINEL_ENABLE_TEST_API | false | Exposes `POST /api/v1/test/action`, which sends real actions to agents |

`.env.example` lists every variable, including the optional ones.

Threat intelligence is off by default. When a source is configured, the server
asks that third party about the public addresses behind **alerts only**, never
about every connection, because each lookup sends the address to the source and
spends its quota. A confirmed malicious address raises a
`threat-intel/ip-reputation` alert, once per host and address per hour.

File hash reputation is off by default as well. With
`HASH_REPUTATION_ENABLED=true` the server asks CIRCL hashlookup, MalwareBazaar
and VirusTotal, in that order, about the SHA-256 of the executables that start
and of the files that appear in the agent's watched drop folders. The first
`malicious` or `known_good` answer ends the lookup. Only hashes are sent, never
file contents. A malicious verdict raises a `reputation/<source>` alert.
Verdicts are kept for six hours, also in PostgreSQL when it is configured.

Response actions reach an endpoint only when the request carries
`"confirmed": true`; anything else is answered as a dry run. The dashboard asks
for that confirmation before sending it.

Copy `.env.example` to `.env` and set strong values for `SENTINEL_API_KEY` and
`CLICKHOUSE_PASSWORD` before running Docker Compose.

### Agent Configuration

The agent is configured through environment variables (the install scripts
persist them):

| Variable | Default | Description |
|----------|---------|-------------|
| SENTINEL_SERVER | 127.0.0.1:50051 | Server gRPC address |
| SENTINEL_CERT_DIR | certs | Directory with agent mTLS certs |
| SENTINEL_INSECURE | false | Explicit opt-in to run without TLS (dev only) |
| SENTINEL_AGENT_ID | (generated) | Optional stable identity override |
| SENTINEL_AGENT_ID_FILE | agent.id in the state directory | File where the generated ID is kept |
| SENTINEL_PROCESS_INTERVAL | 2s | Process collection interval |
| SENTINEL_NETWORK_INTERVAL | 5s | Network connection collection interval |
| SENTINEL_FILE_WATCH_INTERVAL | 5s | Drop-folder scan interval |
| SENTINEL_MAX_HASH_BYTES | 134217728 | Largest file the agent hashes (128 MB) |
| SENTINEL_HASH_CACHE_ENTRIES | 4096 | Bounded in-memory hash cache |
| SENTINEL_DISABLE_ETW | false | `true` disables the real-time process trace on Windows (polling only) |
| SENTINEL_HTTP_URL | - | Base URL of the server HTTP API. Setting it enables the self-update loop |
| SENTINEL_UPDATE_INTERVAL | 15m | How often the agent checks for a new version |
| SENTINEL_AUTO_UPDATE | true | `false` disables the self-update loop |

The self-update loop replaces the agent binary when the server publishes a
different version. It checks the download against the SHA-256 that the same
server publishes; there is no signature.

## Security Notes

This is a demonstration EDR system. Production deployment requires:
- Custom detection rules for your environment
- Proper TLS certificate management
- Network segmentation
- Backup and disaster recovery
- Security policies and procedures

## License

MIT License - See [LICENSE](LICENSE).

## Warning

This software is for defensive security purposes only. It does not include any capabilities for evading detection, persistence mechanisms, or any offensive security techniques.
