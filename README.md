# Sentinel EDR / XDR

Sistema de detección y respuesta en endpoints (EDR) y telemetría extendida (XDR) con monitorización en tiempo real, motor de reglas Sigma + YARA, correlación secuencial, File Integrity Monitoring (FIM), auditoría de postura CIS, inventario de software con detección de CVEs, Live Query SQL e ingesta de sensores externos (Suricata, Zeek, Falco y Tetragon).

---

## Arquitectura

- **Agente (Windows / Linux)**:
  - **Windows**: ETW en tiempo real (`Microsoft-Windows-Kernel-Process`, `Microsoft-Windows-DNS-Client`, `Microsoft-Windows-Kernel-Registry`), lector de **Windows Event Log** con bookmarks persistentes (`Sysmon` IDs 1/3/11/12-14/22, `Security` 4688, `PowerShell` 4104), **FIM en tiempo real** (`ReadDirectoryChangesW`), escáner **YARA** en Go puro, postura **CIS**, inventario de software y **Live Query SQL** (`osqueryi` o motor nativo).
  - **Linux**: eventos de ejecución en tiempo real vía `NETLINK_CONNECTOR` (`proc_connector`) con fallback a `/proc` y atribución de contenedores (`docker`, `containerd`, `crio`, `podman`), **FIM en tiempo real** (`inotify`), escáner **YARA**, postura **CIS**, inventario (`dpkg`/`apk`) y **Live Query SQL**.
- **Servidor (Go)**: gRPC con mTLS, API REST (Gin), WebSockets, almacenamiento de eventos/alertas en **ClickHouse**, registro de agentes y caché de veredictos en **PostgreSQL**, motor **Sigma** (~3.100 reglas), **correlación secuencial** tipo EQL, enriquecimiento **OSV.dev** / **ThreatFox** / **Reputación IP & Hash**, e ingestores externos (**Suricata EVE**, **Zeek**, **Falco**, **Tetragon**).
- **Dashboard UI (Next.js / React)**: gestión de agentes, alertas, cuarentena, consola remota, despliegue one-liner y respuesta activa.

---

## Despliegue con Docker (Recomendado para el Servidor + UI)

### Instalación automática del Servidor en un comando (One-Liner)

**Linux** (Docker + Docker Compose v2):
```bash
curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/scripts/install-server.sh | bash
```

**Windows** (PowerShell + Docker Desktop):
```powershell
irm "https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/scripts/install-server.ps1" | iex
```
Ambos scripts clonan el repositorio, generan automáticamente `.env` con claves aleatorias y certificados mTLS en `certs/`, y levantan ClickHouse, PostgreSQL, Sentinel Server y Sentinel UI.

### Instalación en Proxmox VE (LXC) — ProxMenux / Community Scripts

Para desplegar el servidor en un contenedor **LXC Debian 12 no privilegiado** en Proxmox VE 8+ (con Docker `nesting=1,keyctl=1`):

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/proxmox/install-proxmox-lxc.sh)"
```

Consulta la guía completa para **ProxMenux** (`https://proxmenux.com`) y los manifiestos listos para **community-scripts/ProxmoxVE** en [`proxmox/README.md`](proxmox/README.md).

### Instalación manual con Docker Compose

### Requisitos previos
- Docker y Docker Compose v2 (`docker compose`).
- Certificados mTLS en `certs/` y variables en `.env`.

### 1. Preparar entorno y certificados
```bash
cp .env.example .env
# Edita .env y define contraseñas/claves seguras para:
#   SENTINEL_API_KEY
#   CLICKHOUSE_PASSWORD
#   POSTGRES_PASSWORD

# Generar certificados mTLS (ca.crt, server.crt, server.key, agent.crt, agent.key)
go run scripts/generate_certs.go
```

### 2. Construir y levantar todo el stack
```bash
docker compose up -d --build
```

Esto levanta 4 servicios principales:
- **ClickHouse**: puertos `8123` (HTTP) y `9000` (nativo) — eventos y alertas.
- **PostgreSQL**: puerto `5432` — registro de agentes y caché de hashes.
- **Sentinel Server**: puertos `8080` (REST/WS) y `50051` (gRPC mTLS), con binarios de agente embebidos en `/deploy` para instalaciones one-liner.
- **Sentinel UI**: puerto `3002` — panel web (`http://localhost:3002`).

### 3. Comprobar estado y logs
```bash
curl http://localhost:8080/health
docker compose ps
docker compose logs -f server
```

Para actualizar solo el servidor tras cambios en el código:
```bash
docker compose up -d --build server
```

---

## Instalación y Uso por Sistema Operativo

### Windows (Agente y Servidor)

#### Opción A: Despliegue automático del agente (one-liner)
Desde PowerShell **como Administrador** (necesario para ETW, Event Log y FIM en rutas del sistema):

**Directo desde tu servidor Sentinel** (incluye certificados mTLS y auto-registro):
```powershell
irm "http://<IP_SERVIDOR>:8080/api/v1/deploy/agent.ps1?api_key=<TU_API_KEY>" | iex
```

**O vía script de GitHub** (apuntando al servidor o descargando desde GitHub Releases):
```powershell
$env:SENTINEL_SERVER_URL="http://<IP_SERVIDOR>:8080"; $env:SENTINEL_API_KEY="<TU_API_KEY>"; irm "https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/scripts/install-agent.ps1" | iex
```
El instalador descarga `sentinel-agent-windows-amd64.exe`, verifica su SHA-256 contra `/api/v1/deploy/checksums`, instala los certificados mTLS y registra la tarea programada/servicio con auto-actualización habilitada.

> **Tip**: Si instalas [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) y activas PowerShell ScriptBlock Logging (4104), el agente los leerá automáticamente con bookmarks persistentes en `winlog_bookmarks.json`.

#### Opción B: Compilación y ejecución manual en Windows
```powershell
# Compilar agente y servidor
go build -o bin/sentinel-agent-windows.exe ./cmd/agent
go build -o bin/sentinel-server.exe ./cmd/server

# Ejecutar agente apuntando al servidor
$env:SENTINEL_SERVER = "127.0.0.1:50051"
$env:SENTINEL_CERT_DIR = "certs"
$env:SENTINEL_API_KEY = "<TU_API_KEY>"
.\bin\sentinel-agent-windows.exe
```

---

### Linux (Agente y Servidor)

#### Opción A: Despliegue automático del agente (`systemd` one-liner)

**Directo desde tu servidor Sentinel** (incluye certificados mTLS y auto-registro):
```bash
curl -fsSL "http://<IP_SERVIDOR>:8080/api/v1/deploy/agent.sh?api_key=<TU_API_KEY>" | sudo bash
```

**O vía script de GitHub** (apuntando al servidor o descargando desde GitHub Releases):
```bash
curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/scripts/install-agent.sh | sudo SENTINEL_SERVER_URL="http://<IP_SERVIDOR>:8080" SENTINEL_API_KEY="<TU_API_KEY>" bash
```
El script descarga `sentinel-agent-linux-amd64`, verifica su SHA-256, configura los certificados mTLS y crea el servicio `systemd` `sentinel-agent`.

- Para visibilidad completa (`NETLINK_CONNECTOR` `proc_connector` e `inotify` en `/etc/shadow`, `/etc/sudoers`, `/etc/ld.so.preload`), el agente debe ejecutarse como `root` (valor por defecto en `systemd`). Si no tiene privilegios, degrada automáticamente a polling sobre `/proc`.

#### Opción B: Compilación y ejecución manual en Linux
```bash
# Compilar agente estático (sin CGO) y servidor
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/sentinel-agent-linux-amd64 ./cmd/agent
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/sentinel-server-linux-amd64 ./cmd/server

# Ejecutar agente en Linux
export SENTINEL_SERVER="127.0.0.1:50051"
export SENTINEL_CERT_DIR="certs"
export SENTINEL_API_KEY="<TU_API_KEY>"
sudo -E ./bin/sentinel-agent-linux-amd64
```

#### Generar binarios de despliegue para ambos sistemas (`deploy/`)
```bash
make build-deploy
```

---

### macOS (Compilación y desarrollo)
El agente compila en macOS (`darwin`) para desarrollo y pruebas de servidor/UI (`make build-server`, `make build-ui`), utilizando los stubs multiplataforma para colectores específicos de Windows/Linux.

---

## Endpoints Principales de la API

Todas las rutas `/api/v1/*` requieren cabecera `X-API-Key: <SENTINEL_API_KEY>` (WebSocket usa `?api_key=`). `/health` es público.

### Core EDR
- `GET /health` — Estado del servidor, ClickHouse, PostgreSQL, TLS y reglas Sigma.
- `GET /api/v1/stats` — Estadísticas globales de eventos, alertas y pipelines.
- `GET /api/v1/agents` — Lista de agentes registrados y estado del stream gRPC.
- `GET /api/v1/alerts` — Alertas recientes (`limit` 1..500).
- `POST /api/v1/alerts/:id/action` — Ejecutar acción de respuesta (`"confirmed": true`).
- `POST /api/v1/events` — Ingesta directa de eventos en el pipeline unificado.
- `WS /api/v1/ws/alerts?api_key=<KEY>` — Stream de alertas en tiempo real.

### Hunting, Postura CIS e Inventario CVE
- `POST /api/v1/agents/:host_id/query` — Ejecuta consultas `SELECT` de solo lectura vía `osqueryi` (si está instalado) o motor nativo (`processes`, `listening_ports`, `network_connections`, `system_info`, `users`, `startup_items`, `installed_packages`, `posture_checks`).
  ```json
  { "query": "SELECT pid, name, path FROM processes LIMIT 20", "engine": "auto" }
  ```
- `POST /api/v1/agents/:host_id/posture` — Lanza auditoría CIS/hardening en el endpoint y guarda el reporte.
- `GET /api/v1/agents/:host_id/posture` — Devuelve el último reporte de postura del host.
- `GET /api/v1/agents/:host_id/inventory?check_cves=true` — Recolecta paquetes instalados y opcionalmente consulta vulnerabilidades en **OSV.dev**.

### Ingestores Externos (NIDS / NDR / Cloud eBPF)
- `POST /api/v1/ingest/suricata` — Ingesta de logs **Suricata EVE JSON** (NDJSON o JSON individual: `alert`, `dns`, `tls`, `http`, `flow`).
- `POST /api/v1/ingest/zeek` — Ingesta de logs **Zeek JSON** (`conn`, `dns`, `ssl`, `http`, `notice`).
- `POST /api/v1/ingest/falco` — Receptor webhook para alertas **Falco / Falcosidekick**.
- `POST /api/v1/ingest/tetragon` — Ingesta de eventos **Cilium Tetragon** (`process_exec`, `process_kprobe`).

---

## Variables de Entorno Clave

### Servidor
| Variable | Defecto | Descripción |
|---|---|---|
| `SENTINEL_API_KEY` | *(requerido)* | Clave de autenticación REST y WebSocket |
| `CLICKHOUSE_DSN` | `tcp://clickhouse:9000?...` | Conexión a ClickHouse |
| `POSTGRES_DSN` | - | DSN PostgreSQL (vacío = modo dev sin persistencia) |
| `GRPC_PORT` / `HTTP_PORT` | `50051` / `8080` | Puertos gRPC y HTTP |
| `GRPC_INSECURE` | `false` | `true` desactiva mTLS (solo desarrollo local) |
| `SIGMA_RULES_PATH` | `rules/sigma` | Directorio de reglas Sigma |
| `DEPLOY_DIR` | `deploy` | Binarios servidos por `/api/v1/deploy` |
| `OSV_CVE_CHECK_ENABLED` | `false` | `true` consulta OSV.dev por defecto en `/inventory` |
| `THREATFOX_ENABLED` | `false` | Feed IOC de hashes ThreatFox |
| `HASH_REPUTATION_ENABLED` | `false` | Reputación de hashes (CIRCL, MalwareBazaar, VT) |

### Agente
| Variable | Defecto | Descripción |
|---|---|---|
| `SENTINEL_SERVER` | `127.0.0.1:50051` | Dirección gRPC del servidor |
| `SENTINEL_CERT_DIR` | `certs` | Directorio con `ca.crt`, `agent.crt`, `agent.key` |
| `SENTINEL_INSECURE` | `false` | `true` conecta sin TLS (solo desarrollo) |
| `SENTINEL_WINLOG_ENABLED` | `true` | Lector de Event Log / Sysmon / PowerShell en Windows |
| `SENTINEL_ETW_DNS` / `SENTINEL_ETW_REGISTRY` | `true` | Proveedores ETW adicionales en Windows |
| `SENTINEL_DISABLE_LINUX_REALTIME` | `false` | Desactiva `proc_connector` en Linux |
| `SENTINEL_FIM_ENABLED` | `true` | Monitorización de integridad de archivos (FIM) |
| `SENTINEL_FIM_PATHS` | *(rutas OS)* | Rutas extra separadas por coma para FIM |

---

## Desarrollo y Pruebas

```bash
# Formatear, validar y compilar todo
gofmt -l ./pkg ./cmd
go vet ./...
make build

# Ejecutar tests
make test
make test-agent
make test-server

# Compilar binario Linux desde Windows/macOS
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/sentinel-agent-linux-amd64 ./cmd/agent
```

### Publicar una Release (CI/CD)
Al hacer push de un tag semántico `v*`, `.github/workflows/release.yml` compila los binarios multiplataforma, genera checksums SHA-256, publica la imagen en GHCR y crea la GitHub Release:
```bash
git tag v1.42.2 && git push origin v1.42.2
```
