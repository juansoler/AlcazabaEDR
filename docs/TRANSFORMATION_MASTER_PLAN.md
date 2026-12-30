# AlcazabaEDR — Transformation Master Plan (`P0`–`P5`)

> **Documento vivo de seguimiento** de la evolución de AlcazabaEDR (`v1.45.2`, commit base `d9f50cf`) hacia una plataforma EDR/XDR predictiva para la era de los ataques autónomos con IA.
> **Regla operativa**: Ninguna tarea se marca como `DONE` hasta que su implementación, pruebas automatizadas y verificación de compilación hayan pasado de forma demostrable.

---

## Métricas Empíricas Verificadas (`2026-12-30`)

| Métrica | Línea Base Inicial | Tras Transformación P1 | Nota Técnica |
|---|---:|---:|---|
| Reglas Sigma cargadas | `3.104` (`3.103` compiladas) | `3.104` (`3.103` compiladas) | Evaluación lazy + `and not` trivaluado |
| Escenarios del laboratorio (Nivel 1 sintético) | `57` (`36` ATK, `21` BEN) | `57` (`36` ATK, `21` BEN) | Nivel 2 (VMs reales Win/Linux) requiere entorno externo |
| Precision / Recall / F1 / FPR | `100.00%` / `100.00%` / `100.00%` / `0.00%` | `100.00%` / `100.00%` / `100.00%` / `0.00%` | Sin regresiones |
| Throughput evaluación | `108–120 ev/s` | `139 ev/s` | +16–29% throughput |
| Memoria asignada (`TotalAlloc`) | `314.03 MiB` | `262.23 MiB` | -16.5% asignaciones |
| Duración `pkg/server/validation` | `37.3s` | `5.227s` (`2.12s` QualityGates) | Test suite acelerada |
| Build completo (`go build ./...`) | PASS | PASS | Incluye 12 paquetes nuevos P2–P5 |
| Build UI (`cd ui && npm run build`) | PASS | PASS | Incluye `PredictiveDefenseView.tsx` |

---

## Estado Global por Fase

### Fase P0 — Fiabilidad Crítica y Cierre de Vulnerabilidades Bloqueantes

| ID | Tarea | Estado | Evidencia / Archivos |
|---|---|---|---|
| **P0-01** | Cierre de fugas de `SENTINEL_API_KEY`, tokens efímeros `pkt1.*` y guardas RBAC `requireAdmin()` | `DONE` | `ui/src/app/config/route.ts`, `ui/src/lib/api.ts`, `ui/src/components/DeployView.tsx`, `docker-compose*.yml`, `ui/Dockerfile`, `cmd/server/{auth,fleet_api,deploy_api,update_checker,response_api}.go`, `pkg/agent/sysmgmt/*` — Tests en `PASS` |
| **P0-02** | Reparación del ABI Windows ETW (`eventTraceLogfileW` 448B, offset 424), parser `v2`/`v3`/`v4`, worker pool y `RegistryKeyTracker` | `DONE` | `pkg/agent/collectors/{process_etw_windows,etw_parse,process}.go` — Tests ABI/parser en `PASS` |
| **P0-03** | Seguridad en respuesta, cuarentena confinada, `nftables` Linux, circuit-breaker, mTLS por host, Ed25519 auto-update y `nil`-guard en `trust.AssessFIM` | `DONE` | `cmd/agent/{main_linux,agent_actions,agent_update,agent_ui}.go`, `cmd/server/{prevention_policy,grpc_service,deploy_api,main}.go`, `pkg/server/trust/engine.go` — Tests en `PASS` |
| **P0-04** | Docker `alpine:3.21` non-root, SMTP Proxy/Notify hardening, `WebSocketHub` sin lock en write, batch `BulkUpdateAlertStatus` y fixes VPatch WAF/NetShield | `DONE` | `Dockerfile.server`, `ui/Dockerfile`, `pkg/server/emailproxy/smtp_proxy.go`, `pkg/server/notify/smtp.go`, `cmd/server/{ws_hub,response_api}.go`, `pkg/agent/vpatch/*`, `pkg/server/vpatch/catalog.go` — Tests en `PASS` |

### Fase P1 — Eficacia Real del EDR

| ID | Tarea | Estado | Evidencia / Archivos |
|---|---|---|---|
| **P1-01** | Evaluación lazy AST Sigma, lógica trivaluada en `and not`, `EvaluateEventWithContext`, `BuildEmailAlert` (todos los adjuntos) y `shouldExclude` unificado en `publishAlert` | `DONE` | `pkg/server/detection/{sigma,sigma_match,sigma_condition,sigma_builtin,engine,web_email_engine}.go`, `pkg/server/ingest/service.go`, `cmd/server/{grpc_service,main}.go` — Tests y validation lab en `PASS` |
| **P1-02** | Fix `SequenceCorrelator` (`PID <= 0` fail-closed, `checkRansomwarePrecursor`), `CorrelatorImpl` estable, `UEBALoader` PostgreSQL + snapshot síncrono sin carrera, MITRE+D3FEND | `DONE` | `pkg/server/pipeline/{sequence,correlation,process_tree,ueba}.go`, `pkg/server/storage/postgres/ueba.go`, `cmd/server/ueba_api.go`, `pkg/server/detection/{mitre,jev}.go` — Tests en `PASS` |
| **P1-03** | Cola WAL cifrada AES-256-GCM en agente (`DiskSpool`) conectada a `agent_run.go`, `SnapshotListeningPorts()`, FIM recursivo acotado (prof. 4, 5.000 ficheros) y `PowerShellCore/Operational` | `DONE` | `pkg/agent/spool/{spool,spool_test}.go`, `cmd/agent/agent_run.go`, `pkg/agent/collectors/{network,fim,fim_windows,winlog_windows}.go`, `pkg/agent/livequery/engine.go` — Tests en `PASS` *(Validación Nivel 2 en VMs reales pendiente de infraestructura externa)* |

### Fase P2 — Inteligencia de Exposición

| ID | Tarea | Estado | Evidencia / Archivos |
|---|---|---|---|
| **P2-01** | Vulnerability Early Warning Engine (`CES` contextual 0–100, Ubuntu vs Debian `/etc/os-release`, fix FP `inventory_match`, Patch Diff pasivo y verificación de cierre) | `DONE` | `pkg/server/storage/postgres/migrations/008_vulnerabilities.sql`, `pkg/server/vuln/{types,ces,engine,*_test}.go`, `pkg/agent/posture/{inventory_parse,inventory_linux,inventory_parse_test}.go`, `pkg/server/vpatch/kev.go` — Tests en `PASS` |
| **P2-02** | Attack Surface Intelligence, Drift Engine, Secret Exposure Metadata (solo SHA-256, nunca valores) y descubrimiento MCP/AI Agents | `DONE` | `pkg/server/storage/postgres/migrations/009_attack_surface.sql`, `pkg/agent/surface/{collector,collector_test}.go`, `pkg/server/surface/{engine,engine_test}.go` — Tests en `PASS` |
| **P2-03** | Attack Path Graph (Dijkstra, chokepoints, simulación contrafactual What-If) + API REST y vista UI `PredictiveDefenseView` | `DONE` | `pkg/server/storage/postgres/migrations/010_attack_graph.sql`, `pkg/server/attackgraph/{graph,graph_test}.go`, `cmd/server/predictive_api.go`, `ui/src/components/PredictiveDefenseView.tsx`, `ui/src/app/page.tsx` — Tests y `npm run build` en `PASS` |

### Fase P3 — Defensa Predictiva

| ID | Tarea | Estado | Evidencia / Archivos |
|---|---|---|---|
| **P3-01** | AI Adversary Behavior Detection (reconocimiento distribuido/adaptativo multi-ventana, Kill-Chain state machine y allowlist `authorized_scanners`) | `DONE` | `pkg/server/storage/postgres/migrations/011_adversary_state.sql`, `pkg/server/aiadversary/{detector,detector_test}.go` — Tests en `PASS` |
| **P3-02** | Deception Intelligence Mesh (señuelos y honeytokens sintéticos sin credenciales reales, despliegue reversible y correlación crítica) | `DONE` | `pkg/server/storage/postgres/migrations/012_deception.sql`, `pkg/agent/deception/{mesh,mesh_test}.go`, `pkg/server/deception/{manager,manager_test}.go` — Tests en `PASS` |
| **P3-03** | Predictive Threat Radar, contrato JEV extendido (`PredictiveContext`) y Predictive Protection Engine reversible con aprobación humana obligatoria | `DONE` | `pkg/server/storage/postgres/migrations/013_predictive_protection.sql`, `pkg/server/detection/jev.go`, `pkg/server/radar/{radar,radar_test}.go`, `pkg/server/protection/{engine,engine_test}.go` — Tests en `PASS` |

### Fase P4 — AI SOC Multiagente

| ID | Tarea | Estado | Evidencia / Archivos |
|---|---|---|---|
| **P4-01** | Orquestador multiagente (8 especialistas RBAC + Coordinator, modo offline determinista por defecto, anti-prompt-injection OWASP ASI01–ASI10 y validador anti-alucinación por `event_id`) | `DONE` | `pkg/server/storage/postgres/migrations/014_aisoc_investigations.sql`, `pkg/server/aisoc/{types,guardrails,coordinator,aisoc_test}.go` — Tests en `PASS` |

### Fase P5 — Producto Empresarial

| ID | Tarea | Estado | Evidencia / Archivos |
|---|---|---|---|
| **P5-01** | Flujo 4-ojos (`approver != requester`), esquema PostgreSQL de auditoría/OIDC y métricas Prometheus `/api/v1/enterprise/metrics` | `DONE` | `pkg/server/storage/postgres/migrations/015_enterprise_state.sql`, `pkg/server/enterprise/{enterprise,enterprise_test}.go`, `cmd/server/predictive_api.go` — Tests en `PASS` |
| **P5-02** | Sonda real de capacidades Linux eBPF CO-RE/LSM con fallback a `proc_connector` y arquitectura honesta Windows Minifilter/ELAM + macOS `EndpointSecurity` | `DONE` (base & diseño) | `pkg/agent/ebpf/{collector_linux,collector_other,ebpf_test}.go`, `docs/KERNEL_AND_MACOS_ARCHITECTURE.md` — Drivers kernel Windows/macOS requieren firma EV/WHQL y entitlement Apple |

---

## Notas de Honestidad Operativa
- **Validación Nivel 2 (VMs reales Windows y Linux):** Requiere infraestructura externa (endpoints reales ejecutando técnicas benignas/Atomic Red Team) antes de declarar eficacia de campo.
- **Sensores de kernel Windows/macOS:** Documentados explícitamente en `docs/KERNEL_AND_MACOS_ARCHITECTURE.md` sin declarar compatibilidad ficticia.
- **Test preexistente en sandbox Windows:** `TestExtendedTCPTable_DecodesOwnConnection` requiere permisos de tabla TCP que el sandbox Windows deniega (`Acceso denegado`).
