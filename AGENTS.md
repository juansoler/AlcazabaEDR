# AGENTS.md - Sentinel EDR Development Guidelines

This file provides guidelines for AI coding agents working on this codebase.

## Build/Lint/Test Commands

### Core Commands
```bash
make build              # Build all components (agent, server, UI)
make build-agent        # Build agent for current platform
make build-agent-linux  # Build Linux agent
make build-agent-windows # Build Windows agent
make build-server       # Build server
make build-ui           # Build Next.js UI
make test               # Run all tests with coverage
make test-agent         # Run agent tests
make test-server        # Run server tests
make lint               # Run golangci-lint
make clean              # Clean build artifacts
```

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
│   ├── agent/main.go
│   └── server/main.go
├── pkg/
│   ├── agent/
│   │   ├── collectors/    # Process, network, hash, resource
│   │   ├── normalizer/    # Event normalization
│   │   ├── queue/         # Encrypted disk queue
│   │   ├── transport/     # gRPC client
│   │   └── actions/       # Action handlers
│   ├── server/
│   │   ├── ingest/        # gRPC server
│   │   ├── storage/       # ClickHouse, PostgreSQL
│   │   ├── detection/     # Sigma, YARA, heuristics
│   │   ├── alerts/        # Alert generation
│   │   ├── response/      # Action orchestration
│   │   └── enrichment/    # Open-source intelligence
│   └── common/            # Shared types, proto
├── ui/                    # Next.js application
├── rules/
│   ├── sigma/            # Detection rules
│   └── yara/             # YARA rules
├── scripts/              # Build/utility scripts
├── tests/                # Integration tests
└── docs/                 # Documentation
```

## Database Schemas

### ClickHouse (Events)
- Events table: Process, network, resource samples
- Partitioned by month
- Ordered by event_type, host_id, timestamp

### PostgreSQL (Metadata)
- Hosts: Registration and status
- Alerts: Alert tracking and audit
- Audit logs: Action history
- Policies: Response policies

## API Conventions

### REST Endpoints
- `GET /api/v1/alerts` - List alerts
- `POST /api/v1/actions/kill` - Kill process
- `POST /api/v1/actions/quarantine` - Quarantine file

### gRPC (Agent-Server)
- `SendEvents` - Stream events from agent
- `GetActions` - Get pending actions
- `Heartbeat` - Health check

### WebSocket
- `WS /api/v1/ws/alerts` - Real-time alert streaming

## Common Patterns

### Event Pipeline
```
Raw Event → Normalize → Queue → Send (gRPC) → Validate → Store → Detect → Alert
```

### Detection Pipeline
```
Event → Sigma Rules → YARA Rules → Heuristics → Correlation → Alert
```

### Response Flow
```
Action Request → Validation → Audit → (Dry-run) → Execute → Notify
```

## Important Notes

### Safety Features
- All destructive actions disabled by default
- `require_approval` flag for sensitive operations
- `dry_run` mode for testing
- Complete audit trail

### Content Signing
- All rules signed before deployment
- Agent verifies signatures on update
- Compromised content rejected

### Performance Targets
- Agent CPU: <2% average
- Memory: <50MB baseline
- Network: Batched events (5s interval)
- Storage: Encrypted on disk

## Getting Help

- Architecture: `docs/architecture.md`
- Deployment: `docs/deployment.md`
- Rules Guide: `docs/rules-guide.md`
- Threat Model: `docs/threat-model.md`
