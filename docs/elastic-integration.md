# Elastic Agent Integration

This document describes how to integrate Elastic Agent with Sentinel EDR.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Endpoints                                        │
│  Windows ──► Elastic Agent ──► Fleet Server ◄── Kibana (manage)     │
│  Linux   ──► Elastic Agent ──► Fleet Server                          │
└─────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     Docker Network                                   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐    │
│  │Elasticsearch│  │  Kibana     │  │    Fleet Server        │    │
│  │  (9200)     │  │  (5601)     │  │     (8220)            │    │
│  └─────────────┘  └─────────────┘  └─────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────┘
                              │
                              ▼ (read-only)
┌─────────────────────────────────────────────────────────────────────┐
│                  Sentinel Backend                                    │
│  - Reads from Elasticsearch via alcazaba_reader user                 │
│  - Generates alerts stored in PostgreSQL                             │
│  - Provides API for telemetry events                                 │
└─────────────────────────────────────────────────────────────────────┘
```

## Quick Start

### 1. Setup Environment

```bash
cp .env.elastic.example .env.elastic
```

Edit `.env.elastic` and set secure passwords:

```env
ELASTIC_PASSWORD=YourSecurePassword123!
KIBANA_PASSWORD=YourKibanaPassword123!
ENCRYPTION_KEY=32CharacterEncryptionKeyHere!
```

### 2. Start Elastic Stack

```bash
make elastic-up
```

### 3. Initialize Elasticsearch

```bash
make elastic-init
```

This script:
- Sets Kibana system password
- Creates `alcazaba_reader` role with read-only access
- Creates `alcazaba_reader` user for Sentinel backend
- Creates ILM policy for data retention
- Starts Kibana and Fleet Server

### 4. Configure Fleet Server Token

1. Access Kibana: http://localhost:5601
2. Go to Management > Fleet
3. Create a Fleet Server policy if not exists
4. Generate a service token
5. Add to `.env.elastic`:
   ```
   FLEET_SERVER_SERVICE_TOKEN=<your-token>
   ```
6. Restart Fleet Server:
   ```bash
   make elastic-restart
   ```

### 5. Configure Sentinel Backend

Add to your `.env` file:

```env
ELASTICSEARCH_ENABLED=true
ELASTICSEARCH_NODE=http://127.0.0.1:9200
ELASTICSEARCH_USERNAME=alcazaba_reader
ELASTICSEARCH_PASSWORD=YourAlcazabaReaderPassword123!
ELASTICSEARCH_INDEX_PATTERN=logs-*,metrics-*,.alerts-security.alerts-*
ELASTICSEARCH_TIMEOUT=30s
```

## Agent Policies

### Windows Server Policy

In Kibana (Management > Fleet > Policies):

1. Create policy: `AlcazabaEDR - Windows Server`
2. Add integrations:
   - System
   - Windows
   - Windows Event Log (Security, System, Application)
   - Custom Windows Event Logs:
     - `Microsoft-Windows-PowerShell/Operational`
     - `Microsoft-Windows-Sysmon/Operational`
     - `Microsoft-Windows-TaskScheduler/Operational`
3. Generate enrollment token

### Linux Server Policy

1. Create policy: `AlcazabaEDR - Linux Server`
2. Add integrations:
   - System
   - Linux Auditd
   - Custom Logs (auth.log, syslog, audit.log)
3. Generate enrollment token

## Installing Elastic Agent

### Windows

```powershell
Invoke-WebRequest -Uri https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.3.0-windows-x86_64.zip -OutFile elastic-agent.zip
Expand-Archive .\elastic-agent.zip -DestinationPath .
cd elastic-agent-9.3.0-windows-x86_64

.\elastic-agent.exe install `
  --url=http://YOUR_FLEET_SERVER:8220 `
  --enrollment-token=YOUR_ENROLLMENT_TOKEN `
  --insecure
```

### Linux

```bash
curl -L -O https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.3.0-linux-x86_64.tar.gz
tar xzvf elastic-agent-9.3.0-linux-x86_64.tar.gz
cd elastic-agent-9.3.0-linux-x86_64

sudo ./elastic-agent install \
  --url=http://YOUR_FLEET_SERVER:8220 \
  --enrollment-token=YOUR_ENROLLMENT_TOKEN \
  --insecure
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/telemetry/events` | GET | Search events from Elastic |
| `/api/v1/telemetry/hosts` | GET | List all hosts |
| `/api/v1/telemetry/hosts/:id` | GET | Host detail with events |
| `/api/v1/telemetry/timeline/:hostId` | GET | Attack timeline for host |
| `/api/v1/telemetry/search` | POST | Advanced Elasticsearch query |
| `/api/v1/elastic/status` | GET | Elasticsearch connection health |

### Example Queries

Get events for a host:
```bash
curl "http://localhost:8080/api/v1/telemetry/events?host=WIN-SERVER01&limit=50"
```

Get host timeline:
```bash
curl "http://localhost:8080/api/v1/telemetry/timeline/WIN-SERVER01?hours=24"
```

Search for PowerShell events:
```bash
curl -X POST "http://localhost:8080/api/v1/telemetry/search" \
  -H "Content-Type: application/json" \
  -d '{"query":"process.name:powershell.exe","types":["process"],"limit":50}'
```

## Data Retention

The ILM policy `alcazaba-retention` is configured:

| Phase | Duration |
|-------|----------|
| Hot | 7 days |
| Warm | 30 days |
| Delete | 90 days |

To modify, edit the policy in `scripts/elastic-init.sh` or apply via Kibana.

## Security

- Elasticsearch bound to `127.0.0.1:9200` (localhost only)
- Kibana bound to `127.0.0.1:5601` (localhost only)
- Fleet Server bound to `127.0.0.1:8220` (localhost only)
- Read-only `alcazaba_reader` user for Sentinel backend
- All access via VPN/private network only

## Troubleshooting

### Elasticsearch not starting

Check logs:
```bash
docker compose -f docker-compose.elastic.yml logs elasticsearch
```

### Fleet Server not starting

Ensure `FLEET_SERVER_SERVICE_TOKEN` is set in `.env.elastic` and obtained from Kibana.

### No events appearing

1. Check Fleet Server is running and agents are enrolled
2. Verify agent policy has correct integrations
3. Check Elasticsearch indices exist:
   ```bash
   curl -u alcazaba_reader:password http://localhost:9200/_cat/indices?v
   ```

## Future Enhancements

- [ ] ClickHouse provider for hybrid storage
- [ ] Kibana dashboard import
- [ ] Osquery Manager integration
- [ ] Elastic Defend integration
- [ ] Real-time alerting via Watcher