# AGENTS.md - Sentinel EDR Development Guidelines

This file provides guidelines for AI coding agents working on this codebase.

## Build/Lint/Test Commands

### Core Commands
```bash
make build              # Build all components (agent, server, UI)
make build-agent        # Build agent for current platform
make build-agent-linux  # Build Linux agent (headless)
make build-agent-windows # Build Windows agent (systray)
make build-deploy       # Build agent binaries for the deploy API
make build-server       # Build server
make build-ui           # Build Next.js UI
make test               # Run all tests with coverage
make test-agent         # Run agent tests
make test-server        # Run server tests
make lint               # Run golangci-lint
make clean              # Clean build artifacts
```

### CI/CD (GitHub Actions)
- `.github/workflows/ci.yml` - On push/PR to main: gofmt, vet, build, tests
  (server packages on Linux, agent on Windows), UI build, Docker image build
- `.github/workflows/release.yml` - On tag `v*`: verify, cross-compile
  binaries (agent Windows, server Linux/Windows, simulator), SHA256 checksums,
  push Docker image to GHCR (`ghcr.io/<owner>/alcazabaedr-server`), and create
  a GitHub Release with artifacts and generated notes
- Version is injected at build time: `-ldflags "-X main.version=<tag>"`
- To cut a release: `git tag v1.0.0 && git push origin v1.0.0`

### Development Commands
```bash
make run-agent          # Run agent locally
make run-server         # Run server locally
make run-ui             # Run UI development server
make run-docker         # Start all services with Docker Compose
make stop-docker        # Stop Docker services
make generate-certs     # Generate mTLS certificates
make deps               # Install dependencies
```

### Single Test Execution
```bash
# Go single test
go test ./pkg/agent/collectors -v

# Run specific test function
go test ./pkg/server/detection -run TestSigmaEngine -v

# Test with coverage for specific package
go test ./pkg/agent/normalizer -coverprofile coverage.out
```

### Docker Commands
```bash
docker-compose up -d --build
docker-compose logs -f server
docker-compose restart server
```

## Code Style Guidelines

### Go (Agent & Server)

#### Imports
- Use standard library imports first
- Then third-party imports
- Group imports by blank line
```go
import (
    "context"
    "fmt"
    "log"
    "time"

    "google.golang.org/grpc"
    "github.com/gin-gonic/gin"

    "sentinel/pkg/agent/collectors"
    "sentinel/pkg/server/storage"
)
```

#### Types
- Use explicit types (no `var` inference)
- Struct tags for JSON serialization
- Pointer receivers for methods modifying state
```go
type AgentConfig struct {
    ServerAddr     string        `json:"server_address"`
    SampleInterval time.Duration `json:"sample_interval"`
    KillEnabled    bool          `json:"kill_enabled"`
}
```

#### Naming Conventions
- **CamelCase** for variables and functions
- **PascalCase** for exported types and functions
- Acronyms: `ID` not `Id`, `URL` not `Url`
- Avoid single-letter variables except loop indices
```go
func NewProcessCollector() *ProcessCollector
func (p *ProcessCollector) Start(ctx context.Context, eventCh chan<- *NormalizedEvent)
```

#### Error Handling
- Return `error` type
- Wrap errors with context
- Don't ignore errors
```go
if err != nil {
    return fmt.Errorf("failed to connect: %w", err)
}
```

#### Context Usage
- Pass `context.Context` as first parameter
- Use `context.Background()` for top-level
- Support cancellation propagation

#### Concurrency
- Use goroutines for I/O operations
- Use channels for communication
- Use `sync.WaitGroup` for known number of goroutines
- Use `sync.Mutex` or `sync.RWMutex` for shared state
```go
for _, task := range tasks {
    go func(t Task) {
        process(t)
    }(task)
}
```

### TypeScript/React (UI)

#### Imports
```typescript
import { useState, useEffect } from 'react'
import { AlertList } from '@/components/AlertList'
import type { Alert } from '@/lib/types'
```

#### Naming
- **PascalCase** for components
- **camelCase** for functions and variables
- Component filename matches component name

#### Component Structure
```tsx
export function AlertList() {
    const [alerts, setAlerts] = useState<Alert[]>([])
    
    useEffect(() => {
        fetchAlerts()
    }, [])
    
    return <div className="alert-list">{alerts.map(a => <AlertItem key={a.id} alert={a} />)}</div>
}
```

### General Guidelines

#### File Organization
- One main type per file for significant types
- Group related functionality
- Keep files under 500 lines if possible
- Use `*_test.go` suffix for test files

#### Testing
- Write unit tests for core logic
- Use table-driven tests in Go
- Aim for 70%+ coverage on critical paths
```go
func TestProcessCollector_DetectChanges(t *testing.T) {
    tests := []struct {
        name    string
        lastPids map[int]bool
        wantNew []int
    }{
        {name: "new process detected", lastPids: map[int]bool{123: true}, wantNew: []int{456}},
    }
}
```

#### Security
- Never log secrets or credentials
- Validate all inputs
- Use parameterized queries
- Encrypt sensitive data at rest
- Use mTLS for all service communication- Reuse objects where possible
-

#### Performance
 Close resources promptly (defer)
- Use buffers for I/O
- Profile before optimizing

## Project Structure

```
sentinel/
├── cmd/
│   ├── agent/            # Agent entrypoint (cross-platform)
│   │   ├── agent_common.go  # Shared: version, env config, TLS loader
│   │   ├── main_windows.go  # Windows agent (systray UI)
│   │   └── main_linux.go    # Linux agent (headless, systemd)
│   ├── server/           # Server entrypoint, split by concern:
│   │   ├── main.go          # Startup/wiring only
│   │   ├── grpc_service.go  # AgentService gRPC (Stream, Register, Heartbeat)
│   │   ├── http_api.go      # REST routes (gin)
│   │   ├── ws_hub.go        # WebSocket hub + origin-checked upgrader
│   │   ├── auth.go          # X-API-Key middleware
│   │   ├── deploy_api.go    # Agent deployment (scripts, binaries, certs)
│   │   └── response_api.go  # Threat response endpoints
│   ├── attack_simulator/ # Test event generator (HTTP API)
│   └── test/             # Manual test scripts (//go:build ignore)
├── pkg/
│   ├── agent/
│   │   ├── collectors/    # Process, network (native APIs + /proc)
│   │   └── platform/      # Platform helpers
│   ├── server/
│   │   ├── actions/       # Action execution + safety (dry-run, approval, audit)
│   │   ├── detection/     # Sigma engine + alert service
│   │   ├── ingest/        # Normalize -> pipeline -> detect -> persist
│   │   ├── pipeline/      # Dedup, baseline, scoring, correlation
│   │   ├── response/      # Response orchestration (quarantine, allowlist)
│   │   └── storage/       # ClickHouse client + event writer, PostgreSQL client + migrations
│   └── common/            # Shared types, proto
├── ui/                    # Next.js application
│   └── src/
│       ├── app/           # page.tsx (orchestration only)
│       ├── components/    # Views, modals, cards
│       └── lib/           # api.ts (apiFetch + X-API-Key), types.ts, utils.ts
├── rules/
│   ├── sigma/            # Sigma detection rules
│   └── yara/             # YARA file-content rules (not evaluated yet)
├── scripts/              # Build/utility scripts
├── tests/                # Integration tests
└── docs/                 # Documentation
```

## Database Schemas

### ClickHouse (Events)
- Events table: process, network samples
- Alerts table: alert records
- Partitioned by month
- Ordered by event_type, host_id, timestamp

### PostgreSQL (Metadata)
- Required when `POSTGRES_DSN` is set; server refuses to start without it
- Migrations are embedded (`//go:embed migrations/*.sql`) and applied once at
  startup with a checksum + advisory-lock guard
- Tables: `agents` (agent registry), `schema_migrations`
- Events and alerts live in ClickHouse; PostgreSQL holds metadata only

### Development mode
- No `POSTGRES_DSN`: the server runs with PostgreSQL disabled (explicit dev mode)
  and logs a warning at startup; the agent registry does not persist across restarts

## API Conventions

### Authentication
- All `/api/v1/*` endpoints require the `X-API-Key` header (except `/health`)
- Key comes from `SENTINEL_API_KEY` env var; if unset, a random key is
  generated and logged at server startup (dev mode)
- WebSocket clients pass it as `?api_key=` query param
- The UI reads `NEXT_PUBLIC_API_KEY`; all fetches go through `src/lib/api.ts`

### REST Endpoints
- `GET /api/v1/alerts` - List alerts
- `POST /api/v1/alerts/:id/action` - Execute response action on alert
- `GET /api/v1/quarantine` - List quarantined files
- `GET /api/v1/allowlist` - List allowlist entries
- `DELETE /api/v1/data/clear` - Clear all data (requires `?confirm=CLEAR_ALL_DATA`)
- `POST /api/v1/events` - Ingest an event through the single ingestion path
- `GET /api/v1/agents` - Agent registry (PostgreSQL) + connected agents (gRPC)

### Agent Deployment (one-liner installs)
- `GET /api/v1/deploy/agent.ps1` - Templated PowerShell installer (Windows)
- `GET /api/v1/deploy/agent.sh` - Templated bash installer (Linux, systemd)
- `GET /api/v1/deploy/checksums` - SHA256 of the downloadable agent binaries
- `GET /api/v1/deploy/download/:platform` - Agent binary (windows|linux)
- `GET /api/v1/deploy/certs/:name` - Agent mTLS certs (ca.crt, agent.crt, agent.key)
- `GET /api/v1/deploy/info` - Available binaries, TLS status, version
- Scripts are rendered server-side with ServerURL/APIKey/GRPCAddr baked in;
  one-liners pass the key as `?api_key=` (accepted by the auth middleware)
- Binaries come from `DEPLOY_DIR` (default `deploy/`, `/deploy` in Docker);
  build locally with `make build-deploy`

### gRPC (Agent-Server)
- `Stream` - Bidirectional: agent sends events, server pushes actions
- `SendEvents` - Stream events from agent (one-way)
- `Register` - Agent registration
- `SendHeartbeat` - Health check
- `GetActions` - Deprecated (returns Unimplemented; use Stream)
- mTLS required by default; `GRPC_INSECURE=true` for local dev only

### WebSocket
- `WS /api/v1/ws/alerts` - Real-time alert streaming
- Origin checked against `CORS_ORIGINS`

## Common Patterns

### Event Pipeline
```
Raw Event (proto) → Normalize → Pipeline (dedup/scoring/baseline/correlation) → Detect (Sigma + heuristic) → Persist (ClickHouse) → Broadcast (WS/gRPC)
```

### Ingestion
- Single path: `pkg/server/ingest` normalizes the `*pb.Event`, runs the pipeline,
  evaluates the detection engine and persists/broadcasts the alerts.
- Consumed by the gRPC bidirectional `Stream`, the one-way `SendEvents` and the
  HTTP `POST /api/v1/events` alike; all three produce the same result.

### Detection Pipeline
```
Event → Sigma Rules → Pipeline Scoring → Correlation → Alert
```

### Response Flow
```
Action Request → Validation → Dry-run → Execute → Audit → Notify
```

### Response Actions (server)
- Destructive actions (terminate/kill, quarantine, block) run in dry-run first
  and require operator approval before execution.
- Only action types the agent implements are accepted (`kill`, `terminate`,
  `quarantine`, `block`, `allow`); anything else is rejected.
- Approved actions are forwarded to the agent through the gRPC bidirectional
  stream (`AgentStreamManager`).

### Threat Intelligence (server)
- Off by default: enabled only when `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY` or
  `ALIENVAULT_OTX_ENABLED=true` is set, because lookups send addresses to
  third parties.
- **ThreatFox file-hash IOC feed**: off by default (`THREATFOX_ENABLED=false`).
  When enabled, the server keeps a cached copy of indicators published by
  threatfox-api.abuse.ch and matches them against the SHA-256 hashes agents
  report for files. Alerts carry `Source = threatfox`, `IOCType = file`,
  `RuleID = threatfox/<ioc_id>`, `DetectionMethod = ioc`. A background refresh
  loop keeps the cache fresh; no data leaves the server and no destructive action
  follows an IOC hit alone — it goes through the same human approval path as other
  actions.

## Important Notes

### Safety Features
- All destructive actions disabled by default (dry-run mode)
- `require_approval` flag for sensitive operations
- Complete audit trail

### Content Signing
- Not implemented: detection rules are not signed or verified
- The agent keeps its own identity on disk (stable across restarts)

### Performance Targets
- Agent CPU: <2% average
- Memory: <50MB baseline
- Network: Batched events (5s interval)
- Storage: Encrypted on disk

## Getting Help

- Architecture: `docs/EDR_ARCHITECTURE.md`
- Deployment: `docs/deployment.md` (see the repository root for older docs)
- Rules Guide: `docs/rules-guide.md`
- Threat Model: `docs/threat-model.md`
