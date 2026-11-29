# Sentinel EDR - Sistema de Detección y Respuesta Mejorado

## Ronda 2026-11-29 (Fase 0: Base fiable de eventos, detección y persistencia)

### Objetivo
Base fiable para las fases siguientes: un único path de ingesta, normalización
canónica, detección real con reglas builtin, persistencia real y tests antes de
activar nuevas detecciones.

### Ingesta (único path)
- Nuevo paquete `pkg/server/ingest`: `NormalizeEvent(event *pb.Event, receivedAt time.Time)`
  produce el `*pipeline.NormalizedEvent` canónico; el `Service` corre
  normalizar -> pipeline -> engine -> persistir -> broadcast.
- Los tres consumidores (gRPC bidireccional `Stream`, `SendEvents`, HTTP
  `POST /api/v1/events`) usan el mismo service: Stream y SendEvents comparten
  el resultado (test de paridad en `cmd/server`).

### Normalización canónica
- Un solo formato por tipo de evento antes de que los engines lo vean.
- SHA-256 canónica del path/cmdline para comparar binaries y comandos; el hash
  del proceso se mantiene como identidad del binario.
- `parent_path` (campo 11 del `ProcessEvent`) con fallback a `parent_name` para
  agentes viejos; la ruta del padre solo se usa cuando existe, para no atribuir
  PIDs reciclados.

### Detección
- Motor: metadatos de engine (`sigma`, versión, reglas builtin/local), sources.
- `eventToMap` usa hashes canónicos, direcciones normalizadas y `hashes` juntos.
- `widen()` para selectores de lista; condiciones con `all of`/`1 of` etc.
- Reglas builtin cargadas y evaluadas; reglas invalidas se rechazan al cargar.

### Persistencia
- ClickHouse: columnas nuevas en alerts (`event_id`, `detection_method`,
  `rules_version`, `source`, `engine`, `engine_version`, `ioc_type`, `ioc_value`,
  `metadata_json`); metadata acotada a 4096 bytes.
- PostgreSQL: nuevo paquete `pkg/server/storage/postgres` (pool pgx, migraciones
  embebidas con checksum + advisory lock, tabla `agents`, registry de agentes).
- PostgreSQL requerido con `POSTGRES_DSN`; modo desarrollo explícito sin DSN.

### Tests antes de habilitar detecciones nuevas
- `pkg/server/ingest` (normalizer + service), `pkg/server/detection/alert_service`,
  `pkg/server/pipeline/canonical`, `sigma_builtin`, `storage/postgres`, agent
  hasher: todos en verde.

## Ronda 2026-11-28 (Respuesta, Despliegue, Higiene)

### Respuesta (fase 3, primer frente)
- `POST /api/v1/alerts/:id/action` ahora pasa por la política de acciones:
  dry-run por defecto, aprobación para acciones destructivas (terminate/kill,
  quarantine, block) antes de ejecutarse, y reenvío al agente vía gRPC stream.
- Acciones no soportadas por el agente (p.ej. `isolate`) se rechazan con 400.
- `GET /api/v1/evaluate/file` ya no fabrica un veredicto: devuelve
  `pending_analysis` salvo que el hash esté en allowlist (estado `allowed`).
- El manager registra cada respuesta (persistida en `data/response_actions.json`).

### Threat intel (fase 3, worker async)
- Nuevo `ThreatIntelWorker`: consume encolados de forma async, fuera del path de
  detección. Solo consulta la dirección remota publica de eventos que ya
  generaron alerta, y solo si es una IP publica.
- Cliente reescrito contra las APIs reales: GreyNoise Community
  (`/v3/community/{ip}`), OTX seccion `general` (con validacion de falsos
  positivos) y AbuseIPDB (`/api/v2/check`).
- Corregido: un fallo de red ya no se cachea como "limpio" (era un falso
  negativo); el resultado lista que fuentes respondieron y cuales fallaron.
- Desactivado por defecto; se activa con `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`
  o `ALIENVAULT_OTX_ENABLED=true`.
- Un hallazgo malicioso genera la alerta `threat-intel/ip-reputation` (una por
  host y direccion, max. una vez por hora).

### Despliegue
- `GET /api/v1/deploy/checksums` publica el SHA256 de los binarios del agente.
- Los instaladores (PowerShell + bash) verifican el hash descargado y abortan si
  no coincide.

### Higiene
- Eliminado el matcher YARA simulado y el paquete `elastic_signals`.
- CI: `go test -race` para server + job de golangci-lint.

## Ronda de Mejoras 2026-11 (Build, Seguridad, Tests, Refactor)

### Build
- Eliminado `pkg/agent/systray` (código muerto que no compilaba; el agente usa
  systray inline en `cmd/agent/main_windows.go`)
- Eliminado `pkg/server/ingest` (código muerto con stubs sin implementar)
- `cmd/test/` con `//go:build ignore` (3 funciones main rompían `go build ./...`)
- `gofmt` aplicado a todo el proyecto; `go vet` limpio

### Seguridad
- Autenticación API: header `X-API-Key` en `/api/v1/*` (`SENTINEL_API_KEY`;
  si no se define, se genera una clave aleatoria al arrancar)
- WebSocket: `CheckOrigin` valida contra `CORS_ORIGINS` (antes aceptaba todo)
- gRPC: seguro por defecto; modo sin mTLS solo con `GRPC_INSECURE=true` explícito
- Credenciales de Docker externalizadas a `.env` (sin contraseñas hardcodeadas)
- UI envía `X-API-Key` vía `NEXT_PUBLIC_API_KEY` (`src/lib/api.ts`)

### Bugs corregidos
- Event IDs del agente con precisión de nanosegundos (antes colisionaban
  dentro del mismo segundo)
- **Scorer**: el whitelist de cloud ASNs nunca aplicaba con formato "AS15169"
  (`parseASNResult` no manejaba el prefijo); corregido usando `parseASN`
- `GetActions` gRPC devolvía una acción dummy hardcodeada → ahora `Unimplemented`
  (las acciones reales van por el `Stream` bidireccional)
- Log spam: eliminado `log.Printf` por cada evento; contador agregado cada 1000

### Código eliminado
- Mocks: `/api/v1/simple/alerts`, `/api/v1/test/add-alert`
- Archivos basura en raíz: `nul`, `log.txt`, `server_logs.txt`, binarios de test

### Tests (nuevos)
- `pipeline/deduplicator_test.go` — ventana, claves, conteo
- `pipeline/scorer_test.go` — pesos, umbrales, cap 100 (descubrió el bug de ASN)
- `pipeline/baseline_test.go` — aprendizaje, desviación, claves por proceso
- `pipeline/correlation_test.go` — ventana 5m, claves estables, pruning
- `collectors/process_test.go` — `diffPids` (nuevos/terminados), table-driven

### Refactor
- `cmd/server/main.go` (1089 → ~200 líneas): separado en `grpc_service.go`,
  `http_api.go`, `ws_hub.go`, `auth.go`
- `ui/src/app/page.tsx` (2517 → ~560 líneas): 11 componentes en
  `src/components/`, tipos en `src/lib/types.ts`, utilidades en `src/lib/utils.ts`,
  cliente API en `src/lib/api.ts`

---

## Resumen de Mejoras Implementadas

### 1. Corrección WMIC (Crítico)
- **Archivo**: `pkg/agent/collectors/process.go`
- **Problema**: WMIC está deprecated en Windows moderno
- **Solución**: API nativa de Windows usando `CreateToolhelp32Snapshot`, `OpenProcess`, `QueryFullProcessImageName`

### 2. Arquitectura de Filtrado en Capas
```
RAW EVENT → NORMALIZATION → BASELINE → ENRICHMENT → SCORING → CORRELATION → ALERT
```
- **Archivo**: `pkg/server/pipeline/pipeline.go`

### 3. Whitelist ASN Cloud Providers
Reduce 60-70% del ruido filtrando IPs de cloud:
- AS15169 → Google
- AS8075 → Microsoft
- AS13335 → Cloudflare
- AS16509 → Amazon AWS

### 4. Deduplicación Temporal
- Ventana: 30 segundos
- Clave: origen+destino+puerto+protocolo
- Archivo: `pkg/server/pipeline/deduplicator.go`

### 5. Sistema de Scoring
| Factor | Peso |
|--------|------|
| IP maliciosa (>70) | +40 |
| Puerto raro | +10 |
| Proceso no firmado | +15 |
| Frecuencia anómala | +20 |
| Tor exit node | +30 |
| Cloud whitelisted | -15 |

**Umbrales**:
- <30: Ignorar
- 30-59: Info
- 60-79: Warning
- ≥80: Alerta Real

### 6. APIs Threat Intelligence
- **AbuseIPDB**: 1,000 consultas/día gratis
- **AlienVault OTX**: IOCs abiertos
- **GreyNoise**: Tor/Scanners/Cloud detection
- Cache: 1 hora configurable
- Archivo: `pkg/server/enrichment/threat_intel.go`

### 7. Correlación de Eventos
- Ventana: 5 minutos
- Vincula procesos + conexiones IPs + puertos
- Archivo: `pkg/server/pipeline/correlation.go`

### 8. Baseline Behavior
- Mínimo 5 muestras para baseline
- Threshold desviación: 0.3
- Archivo: `pkg/server/pipeline/baseline.go`

### 9. UI Incidents
Muestra incidentes correlacionados con timeline y explicación:
- `pkg/server/pipeline/ui_types.go`

### 10. ML Anomaly Detection
- Isolation Forest
- One-Class SVM
- Logistic Regression
- Ensemble detector
- Archivo: `pkg/server/ml/anomaly.go`

## Configuración

### Variables de Entorno del Servidor

```bash
CLICKHOUSE_DSN=tcp://clickhouse:9000?username=sentinel&password=sentinel&database=sentinel
GRPC_PORT=50051
HTTP_PORT=8080
CORS_ORIGINS=http://localhost:3002,http://localhost:3000
ABUSEIPDB_API_KEY=tu_api_key
GREYNOISE_API_KEY=tu_api_key
```

### Configuración del Pipeline

El pipeline se configura en `pkg/server/pipeline/config.example.json`:

```json
{
  "pipeline": {
    "deduplication_window_seconds": 30,
    "correlation_window_minutes": 5
  },
  "enrichment": {
    "enable_ip_reputation": true,
    "enable_geoip": true,
    "enable_asn": true,
    "common_ports": [80, 443, 8080, 53],
    "cloud_provider_asns": [15169, 8075, 13335, 16509]
  },
  "scoring": {
    "thresholds": {
      "ignore": 30,
      "info": 60,
      "warning": 80
    }
  }
}
```

## API Endpoints

### Eventos y Alertas
- `GET /api/v1/events` - Lista eventos
- `GET /api/v1/alerts` - Lista alertas
- `GET /api/v1/incidents` - Lista incidentes correlacionados
- `GET /api/v1/pipeline/stats` - Estadísticas del pipeline

### WebSocket
- `WS /api/v1/ws/alerts` - Alertas en tiempo real

### Incident Response
- `POST /api/v1/actions/kill` - Terminar proceso
- `POST /api/v1/actions/quarantine` - Cuarentenar archivo
- `POST /api/v1/actions/isolate` - Aislar host

## Construcción

```bash
make build           # Compilar todo
make build-agent     # Solo agente
make build-server    # Solo servidor
make test            # Ejecutar tests
```

## Uso

### Iniciar Servidor
```bash
./bin/server
```

### Iniciar Agente (Windows)
```bash
./bin/agent-windows.exe
```

## Métricas de Rendimiento

- Agente CPU: <2% promedio
- Memoria agente: <50MB baseline
- Network: Eventos en batch (intervalo 5s)
- Storage: Encriptado en disco

## Seguridad

- mTLS para comunicación agente-servidor
- Auditoría completa de acciones
- Modo dry-run para acciones destructivas
- Validación de reglas antes de despliegue
