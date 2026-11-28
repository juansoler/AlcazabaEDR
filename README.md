# Sentinel EDR

Endpoint Detection and Response (EDR) system with real-time monitoring and threat detection.

## Architecture

- **Agent**: Windows/Linux agents collect process, network, resource, and hash events
- **Server**: gRPC server with mTLS, ClickHouse storage, and multiple detection engines
- **UI**: React dashboard with real-time alerts and agent management

## Features

- ✅ Real-time event collection (process, network, resources, hashes)
- ✅ Multiple detection engines (Sigma, YARA, heuristics)
- ✅ Secure mTLS communication between agents and server
- ✅ ClickHouse for high-performance event storage
- ✅ PostgreSQL for metadata and alerts
- ✅ React dashboard with live updates
- ✅ Automated alert generation (edr-007, edr-008, edr-010, edr-012)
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
- **ClickHouse**: http://localhost:8123 (Web UI)
- **PostgreSQL**: localhost:5432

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

```bash
# Example with authentication
curl -H "X-API-Key: $SENTINEL_API_KEY" http://localhost:8080/api/v1/stats
```

## Security Features

- **mTLS Authentication**: All agent-server communication encrypted
- **Content Signing**: Detection rules signed and verified
- **Dry Run Mode**: All destructive actions disabled by default
- **Audit Trail**: Complete action logging
- **Safe Defaults**: No auto-remediation without approval

## Technology Stack

- **Agent**: Go (gRPC, Windows API, Linux syscalls)
- **Server**: Go (Gin, ClickHouse, PostgreSQL)
- **Database**: ClickHouse (events), PostgreSQL (metadata)
- **UI**: Next.js, React, TypeScript, Tailwind CSS
- **Container**: Docker Compose

## Development

```bash
# Build all components
make build

# Run tests
make test

# Lint code
make lint

# Generate certificates
go run scripts/generate_certs.go
```

## CI/CD and Releases

GitHub Actions builds and tests every push to `main` (`.github/workflows/ci.yml`).

To publish a release, push a semver tag:

```bash
git tag v1.0.0
git push origin v1.0.0
```

The release workflow (`.github/workflows/release.yml`) then:

1. Verifies builds and tests pass
2. Cross-compiles `sentinel-agent-windows-amd64.exe`,
   `sentinel-server-linux-amd64`, `sentinel-server-windows-amd64.exe` and the
   attack simulator, with the tag injected as version (`-X main.version`)
3. Generates SHA256 checksums
4. Builds and pushes the server image to
   `ghcr.io/<owner>/alcazabaedr-server:<version>` (plus `latest`)
5. Creates a GitHub Release with all artifacts and auto-generated notes

## Detection Rules

Currently implements automated detection for:
- **edr-007**: Credential Dumping Activity (critical)
- **edr-008**: Lateral Movement via WMIExec (high)
- **edr-010**: DNS Tunneling (high)
- **edr-012**: PowerShell AMSI Bypass (high)

## Architecture Diagram

```
Agent (mTLS) → Server → Detection Engines → Alerts → Dashboard
      ↓              ↓             ↓
   Events       ClickHouse    PostgreSQL
```

## Configuration

### Environment Variables
| Variable | Default | Description |
|----------|---------|-------------|
| GRPC_PORT | 50051 | gRPC listening port |
| HTTP_PORT | 8080 | HTTP API port |
| SENTINEL_API_KEY | (random, logged at startup) | API key for HTTP/WebSocket auth. Set explicitly in production |
| GRPC_INSECURE | false | Set `true` to run gRPC without mTLS (dev only) |
| CLICKHOUSE_DSN | tcp://clickhouse:9000?... | ClickHouse connection |
| POSTGRES_DSN | postgresql://... | PostgreSQL connection |
| CORS_ORIGINS | http://localhost:3002,... | Allowed origins (HTTP + WebSocket) |
| MTLS_CERT_DIR | certs | Directory with server.crt/server.key/ca.crt |
| NEXT_PUBLIC_API_KEY | - | UI: same value as SENTINEL_API_KEY |

Copy `.env.example` to `.env` and set strong values for `SENTINEL_API_KEY`,
`POSTGRES_PASSWORD` and `CLICKHOUSE_PASSWORD` before running Docker Compose.

### Agent Configuration
```yaml
collectors:
  process: enabled
  network: enabled
  hash: enabled
  resources:
    enabled: true
    interval: 5s

actions:
  kill_enabled: false
  quarantine_enabled: false
  isolate_enabled: false
  require_approval: true
```

## Security Notes

This is a demonstration EDR system. Production deployment requires:
- Custom detection rules for your environment
- Proper TLS certificate management
- Network segmentation
- Backup and disaster recovery
- Security policies and procedures

## License

MIT License - See LICENSE file

## Warning

This software is for defensive security purposes only. It does not include any capabilities for evading detection, persistence mechanisms, or any offensive security techniques.