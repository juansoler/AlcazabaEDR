# Sentinel EDR

Endpoint Detection and Response (EDR) system with real-time monitoring and threat detection.

## Architecture

- **Agent**: Windows/Linux agents collect process and network events with native
  APIs (Toolhelp/PEB/IP Helper on Windows, `/proc`/`ss`/`netstat` on Linux)
- **Server**: gRPC server with mTLS, ClickHouse storage, in-house Sigma detection,
  heuristic scoring pipeline and alert storage
- **UI**: React dashboard with alerts and agent management

## Features

- ✅ Real-time event collection (process, network, resources, hashes)
- ✅ Sigma detection engine (in-house evaluator over a corpus of ~3,100 rules)
- ✅ Heuristic scoring pipeline (explainable factors, baselines, deduplication)
- ✅ Optional threat intelligence for the addresses behind alerts (off by default)
- ✅ Secure mTLS communication between agents and server
- ✅ ClickHouse for high-performance event storage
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

## Technology Stack

- **Agent**: Go (gRPC, Windows API, Linux syscalls)
- **Server**: Go (Gin, gRPC, ClickHouse, Sigma detection)
- **Database**: ClickHouse (events and alerts)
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
| CORS_ORIGINS | http://localhost:3002,... | Allowed origins (HTTP + WebSocket) |
| MTLS_CERT_DIR | certs | Directory with server.crt/server.key/ca.crt |
| NEXT_PUBLIC_API_KEY | - | UI: same value as SENTINEL_API_KEY |
| SIGMA_RULES_PATH | rules/sigma | Sigma rules directory |
| DEPLOY_DIR | deploy | Agent binaries served by the deploy API |
| ABUSEIPDB_API_KEY | - | Threat intel: enables AbuseIPDB for the addresses behind alerts |
| GREYNOISE_API_KEY | - | Threat intel: enables GreyNoise (free tier: 50 lookups a week) |
| ALIENVAULT_OTX_ENABLED | false | Threat intel: `true` enables AlienVault OTX |
| ALIENVAULT_OTX_API_KEY | - | Optional, raises the OTX rate limit |

Threat intelligence is off by default. When a source is configured, the server
asks that third party about the public addresses behind **alerts only**, never
about every connection, because each lookup sends the address to the source and
spends its quota. A confirmed malicious address raises a
`threat-intel/ip-reputation` alert, once per host and address per hour.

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
