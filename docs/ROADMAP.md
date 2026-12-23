# Hoja de Ruta de Transformación de AlcazabaEDR (`P0` – `P3`)

Esta hoja de ruta traduce los hallazgos de [AUDITORIA_EDR.md](file:///c:/Users/Admin/Documents/sentinel/docs/AUDITORIA_EDR.md) en un plan de ingeniería secuenciado por criticidad, priorizando la fiabilidad estructural, la reducción demostrable de falsos positivos y la seguridad operativa antes de añadir funcionalidades accesorias.

---

## Fase P0 — Críticas (Fiabilidad, Seguridad Operativa y Eliminación de Defectos Destructivos)

### P0.1 — Compilación de patrones Sigma, aislamiento de `logsource` y lógica trivaluada ante telemetría ausente
- **Problema detectado**: Recompilación de expresiones regulares en cada comparación comodín (`38 eventos/s`, `1,32 GiB` asignados en 52 escenarios), contaminación de `powershell_scriptblock` hacia reglas `process_creation`, y evaluación errónea como `true` de `not filter_*` y `Campo: null` cuando el campo no es recolectado por el agente.
- **Evidencia en código**: `pkg/server/detection/sigma_match.go:217-235, 317, 477`, `pkg/server/detection/sigma.go:515-542`.
- **Consecuencia**: Falsos positivos sistemáticos en 50 reglas de SigmaHQ y saturación de CPU/GC en el servidor.
- **Solución técnica**: Precompilar/cachear matchers comodín y regex, excluir eventos sintéticos `powershell_scriptblock` de `process_creation`, restringir reglas sin categoría con `EventID` de Windows EventLog, e introducir validación consciente del esquema de telemetría para que campos no recolectados nunca satisfagan `Field: null` ni inviertan filtros negativos requeridos.
- **Componentes afectados**: `pkg/server/detection/sigma.go`, `sigma_match.go`, `sigma_condition.go`.
- **Dependencias**: Ninguna.
- **Complejidad**: Media.
- **Criterio de aceptación**: `Throughput > 500 eventos/s`, reducción `> 80%` en `TotalAlloc`, 0 falsos positivos por filtros de `ParentCommandLine`/`DestinationHostname`/`OriginalFileName: null`.
- **Pruebas necesarias**: Unit tests de lógica trivaluada/caché en `sigma_test.go` + corpus `BEN-05`, `BEN-12`, `BEN-14`, `BEN-15`.

### P0.2 — Reconstrucción contextual de reglas Builtin (`edr-001`..`edr-022`) y filtrado de reglas informativas de bajo nivel
- **Problema detectado**: Uso de keywords libres (`*lsass*`, `*dumping*`, `*powershell.exe*`), condición incompleta en `edr-008`, reglas ruidosas (`edr-014` `explorer -> cmd`, `edr-018` `FromBase64String`) y reglas muertas (`edr-009`, `edr-010`, `edr-011`, `edr-013`). Además, reglas SigmaHQ `informational`/`low` pensadas como bloques de hunting disparan alertas directas al SOC.
- **Evidencia en código**: `pkg/server/detection/sigma_builtin.go:10-460`, `pkg/server/detection/sigma.go:408-420`.
- **Consecuencia**: `70,00%` de tasa de falsos positivos sobre actividad administrativa y de desarrollo normal.
- **Solución técnica**: Reescribir el conjunto builtin con selectores de campo exactos (`Image|endswith`, `ParentImage|endswith`, combinaciones de argumentos maliciosos y exclusiones acotadas), eliminar reglas muertas sustituyéndolas por detecciones conductuales reales (persistencia SSH, abuso de intérpretes renombrados, servicios/tareas sospechosas, volcado de credenciales) y convertir coincidencias Sigma `low`/`informational` en señales de puntuación/correlación en lugar de alertas aisladas.
- **Componentes afectados**: `pkg/server/detection/sigma_builtin.go`, `pkg/server/detection/sigma.go`, `pkg/server/ingest/service.go`.
- **Dependencias**: P0.1.
- **Complejidad**: Media-Alta.
- **Criterio de aceptación**: `0` alertas en `BEN-01`..`BEN-09`, detección mantenida o superior en `ATK-01`..`ATK-32`.
- **Pruebas necesarias**: `sigma_builtin_test.go` actualizado con pares positivo/negativo + laboratorio `pkg/server/validation`.

### P0.3 — Correlación real por árbol de procesos (`PPID -> PID`) y secuencias multi-etapa vinculadas
- **Problema detectado**: `CorrelatorImpl` agrupa por nombre de binario y produce `CorrelationID` cambiantes; `SequenceCorrelator` enlaza procesos con conexiones de red de otros PIDs independientes en el mismo host.
- **Evidencia en código**: `pkg/server/pipeline/correlation.go:60-137`, `pkg/server/pipeline/sequence.go:109-203`, `pkg/server/pipeline/baseline.go:68-77`.
- **Consecuencia**: Falsos positivos críticos/altos (`BEN-10`, `BEN-11`) e incapacidad para detectar exfiltración/C2 desde binarios temporales (`ATK-29`, `ATK-32`) o agrupar incidentes.
- **Solución técnica**: Implementar un grafo acotado de linaje de procesos por `(HostID, PID)` en el pipeline, propagar un `CorrelationID` estable a todo el árbol de ejecución y sus eventos de red/fichero, exigir vínculo de linaje en `seq-office-shell-net` y `seq-discovery-exfil`, y añadir secuencias conductuales para ráfagas de reconocimiento y ejecución temporal seguida de C2/exfiltración externa.
- **Componentes afectados**: `pkg/server/pipeline/process_tree.go`, `correlation.go`, `sequence.go`, `baseline.go`, `pipeline.go`.
- **Dependencias**: Ninguna.
- **Complejidad**: Media-Alta.
- **Criterio de aceptación**: `BEN-10` y `BEN-11` en `TN`; `ATK-19`, `ATK-29` y `ATK-32` en `TP` con el mismo `CorrelationID` a lo largo de la cadena.
- **Pruebas necesarias**: `correlation_test.go`, `sequence_test.go` y escenarios multi-evento en `pkg/server/validation`.

### P0.4 — Motor unificado de exclusiones acotadas, justificadas y cacheadas en memoria
- **Problema detectado**: `AllowlistEntry` no filtra alertas EDR, lee `allowlist.json` desde disco sin mutex en cada evento DNS/URL y descarta múltiples reglas acotadas para el mismo valor.
- **Evidencia en código**: `pkg/server/response/response.go:270-396`, `pkg/server/ingest/service.go:342-355`.
- **Consecuencia**: Imposibilidad operativa de tratar falsos positivos legítimos con trazabilidad (`BEN-20`) y condición de carrera R/W en disco.
- **Solución técnica**: Proteger `ResponseManager` con caché en memoria bajo `sync.RWMutex`, soportar ámbitos combinados (`RuleID`, `HostID`, `ProcessName`, `ProcessPath`, `SHA256`, `CommandLine`, `User`, `ExpiresAt`, `Justification`), permitir coexistencia de ámbitos distintos y evaluar exclusiones de forma auditada en `ingest.Service`.
- **Componentes afectados**: `pkg/server/response/response.go`, `pkg/server/ingest/service.go`.
- **Dependencias**: Ninguna.
- **Complejidad**: Media.
- **Criterio de aceptación**: `BEN-20` suprimido con contador auditado sin afectar detecciones en otros hosts, procesos o hashes; `go test -race` limpio.
- **Pruebas necesarias**: `allowlist_test.go` (concurrencia, caducidad, múltiples ámbitos, aislamiento de host/proceso) + `BEN-20`.

### P0.5 — Eliminación de suspensión/terminación sobre PIDs adivinados y reparación de contención (`isolate`, `quarantine`, `block`/`unblock`)
- **Problema detectado**: Canarios y entropía atribuyen eventos sin PID de kernel a `writers[0]` y congelan/matan procesos inocentes; `isolateHost` en Windows corta el gRPC con el servidor; `protectedQuarantinePath` en Windows permite borrar `C:\Windows\System32`; `block` puede bloquear el propio servidor, no tiene `unblock`, y `blockDomainOrURL` bloquea IPs compartidas de CDN en el firewall.
- **Evidencia en código**: `pkg/agent/collectors/canary.go:196`, `ransomware_entropy.go:467`, `cmd/agent/agent_events.go:319`, `cmd/agent/main_windows.go:270-345`, `cmd/agent/main_linux.go:43-132`, `cmd/agent/agent_web_email_block.go:171-221`.
- **Consecuencia**: Denegación de servicio autoinfligida y pérdida irreversible de gestión remota de endpoints.
- **Solución técnica**: Marcar candidatos de escritura como no verificados e impedir `auto-suspend`/`auto-terminate` sin atribución fiable; implementar `isolateHost` en Windows mediante rangos IP complementarios que excluyan la IP del servidor (evitando el override `block > allow` de WFP) y `nft -f -` con `input`+IPv6+DHCP en Linux; blindar `C:\Windows` y `Program Files` en `protectedQuarantinePath`; ampliar procesos protegidos; validar IPs protegidas en `block`, añadir `unblock`, eliminar bloqueos IP de CDN en `blockDomainOrURL` y pasar `CreateTime`/`NotAfter` en el diálogo `notify`.
- **Componentes afectados**: `pkg/agent/collectors/{canary,ransomware_entropy}.go`, `cmd/agent/{agent_events,agent_behavior,agent_actions,agent_web_email_block,main_windows,main_linux}.go`, `cmd/server/prevention_policy.go`, `pkg/server/response/response.go`.
- **Dependencias**: Ninguna.
- **Complejidad**: Alta.
- **Criterio de aceptación**: 0 procesos inocentes suspendidos ante canario sin PID verificado; rangos de aislamiento excluyen siempre al servidor; rechazo garantizado de cuarentena en `System32` y bloqueo de IP del servidor.
- **Pruebas necesarias**: Tests unitarios de rangos de aislamiento, rutas protegidas, reversibilidad `unblock` y no-suspensión por PID no atribuido en `cmd/agent`.

### P0.6 — Cierre de escaladas de privilegios locales y separación de credenciales Agente vs. Administrador
- **Problema detectado**: `http://127.0.0.1:18443/` entrega el token local a cualquier usuario permitiendo escritura arbitraria como `SYSTEM`/`root` vía `restore`; `findYaraXDLL()` busca DLLs en rutas escribibles por usuarios; `SENTINEL_API_KEY` de administrador se expone en endpoints sin separación de roles y `Stream` gRPC no fija `host_id` en mensajes sucesivos.
- **Evidencia en código**: `cmd/agent/agent_ui.go:59,89`, `cmd/agent/agent_actions.go:430`, `pkg/agent/scanner/yarax_windows.go:126`, `cmd/server/auth.go:17`, `cmd/server/deploy_api.go:348`, `cmd/server/grpc_service.go:178,326`.
- **Consecuencia**: Compromiso total del host (`SYSTEM`/`root`) y movimiento lateral a toda la flota desde cualquier estación de trabajo.
- **Solución técnica**: Eliminar la exposición del token en `GET /` de la UI local (persistirlo con permisos `0600`) y prohibir restauración fuera de `OriginalPath` o hacia rutas del sistema; restringir `findYaraXDLL()` al directorio seguro del binario; introducir `SENTINEL_AGENT_KEY` de mínimos privilegios para despliegue/agentes separado de `SENTINEL_API_KEY` de operador, comparación en tiempo constante por hash SHA-256 en HTTP/WS y validación estricta de `event.HostId == streamHostID` en todo el stream gRPC.
- **Componentes afectados**: `cmd/agent/{agent_ui,agent_actions}.go`, `pkg/agent/scanner/yarax_windows.go`, `cmd/server/{auth,http_api,deploy_api,grpc_service}.go`.
- **Dependencias**: Ninguna.
- **Complejidad**: Media.
- **Criterio de aceptación**: `GET /` local no filtra el token; `SENTINEL_AGENT_KEY` recibe `403 Forbidden` en endpoints administrativos (`/fleet/jobs`, `/data/clear`, `/alerts/:id/action`); eventos con `host_id` cruzado en un stream son rechazados.
- **Pruebas necesarias**: Tests de seguridad en `cmd/agent` y `cmd/server`.

### P0.7 — Reparación de telemetría ETW Windows 10/11, fuga C-heap DNS, UID efectivo Linux y tests YARA rotos
- **Problema detectado**: Offset `PPID` v1 erróneo en eventos ETW v3/v4 de Windows 10/11; máscaras `MatchAnyKeyword` inválidas en DNS y Registro ETW; fuga nativa en `DnsGetCacheDataTable`; duplicados de procesos cada 30s; Real UID en vez de Effective UID en Linux; y borrado accidental de `yara-rules-core.yar`.
- **Evidencia en código**: `pkg/agent/collectors/process_etw_windows.go:252,328,410`, `url_monitor_windows.go:62`, `process_realtime_linux.go:130`, `process_linux.go:142,157`.
- **Consecuencia**: Pérdida de árbol de procesos y ceguera DNS/Registro en tiempo real en Windows, fuga de memoria en el agente y fallo de CI.
- **Solución técnica**: Parsear `ProcessStart` según `EventDescriptor.Version` (`v0/v1` vs `v2+`) saltando `UserSID`, habilitar keywords válidos en DNS (`0x8000000000000000`) y Registro (`0x1300`), liberar toda la lista `DnsFree`, registrar `procKey` en `c.last` en eventos realtime, leer Effective UID (`fields[2]`) y `/proc/<pid>/exe` en Linux, y restaurar el corpus YARA eliminando ficheros temporales huérfanos.
- **Componentes afectados**: `pkg/agent/collectors/*`, `rules/yara/yaraforge/yara-rules-core.yar`.
- **Dependencias**: Ninguna.
- **Complejidad**: Media.
- **Criterio de aceptación**: Tests unitarios con payloads binarios reales ETW v1 y v3/v4 extrayendo `PID`, `PPID` e `ImageName` exactos; `pkg/agent/scanner` y `pkg/server/rules` en `PASS`.
- **Pruebas necesarias**: `etw_parse_test.go`, `collectors_linux_test.go`, `go test ./pkg/agent/... ./pkg/server/rules`.

---

## Fase P1 — Fundamentales (Explicabilidad JEV, Scoring Contextual, Incidentes y Fiabilidad)

### P1.1 — Motor de Scoring Contextual Multi-Evidencia y Modelo de Decisión JEV (Justificación, Evidencia y Veredicto)
- **Problema detectado**: Scoring estático aislado, sin niveles diferenciados de actividad ni explicación estructurada verificable; `GenerateScoreBreakdown` fabrica porcentajes ficticios.
- **Evidencia en código**: `pkg/server/pipeline/scorer.go`, `pkg/server/ingest/service.go:467`, `pkg/server/response/response.go:705`.
- **Consecuencia**: Alertas opacas sin confianza calibrada y falsos negativos ante técnicas de evasión (`ATK-26`, `ATK-29`, `ATK-30`, `ATK-32`).
- **Solución técnica**: Ampliar el scorer con señales conductuales de línea de comandos, linaje anómalo de servicios/servidores, ejecución desde directorios temporales con actividad de red, persistencia Linux y atenuadores contextuales; clasificar explícitamente en `legitimate` (0–24), `anomalous` (25–49), `suspicious` (50–79) y `malicious` (80–100); e integrar un constructor determinista JEV (`pkg/server/detection/jev.go`) en todas las alertas publicadas sin inventar telemetría.
- **Componentes afectados**: `pkg/server/pipeline/scorer.go`, `pkg/server/detection/{sigma,jev,alert_service}.go`, `pkg/server/ingest/service.go`, `pkg/server/response/response.go`.
- **Dependencias**: P0.2, P0.3.
- **Complejidad**: Media-Alta.
- **Criterio de aceptación**: `Precision >= 95%`, `Recall >= 95%`, `F1 >= 95%`, `FPR <= 5%` en el laboratorio de 52 escenarios; 100% de alertas con estructura JEV completa.
- **Pruebas necesarias**: `scorer_test.go`, `jev_test.go` y puertas de regresión en `pkg/server/validation`.

### P1.2 — Fiabilidad de despacho gRPC, auditoría previa al envío, corrección SQL ClickHouse y API real de Incidentes
- **Problema detectado**: `stream.Send()` sin mutex por agente; `SaveResponseAction` ejecutado después de enviar la orden gRPC; `dispatchConfirmedAndWait` sin registro de auditoría; bug SQL `OR`/`AND` en `GetEventStats`; `UEBAEngine` reescribiendo JSON por evento y alertando sobre hijos firmados de Office; y `GET /api/v1/incidents` hardcodeado.
- **Evidencia en código**: `cmd/server/grpc_service.go:78`, `cmd/server/response_api.go:462,631`, `pkg/server/storage/clickhouse.go:442,587`, `pkg/server/pipeline/ueba.go:284,309`, `cmd/server/http_api.go:324`.
- **Consecuencia**: Pánico/corrupción en HTTP/2 bajo concurrencia, pérdida de trazabilidad de respuesta, full-scan en ClickHouse y ausencia de agrupación de incidentes.
- **Solución técnica**: Añadir mutex de envío por stream en `AgentStreamManager`, persistir acciones `pending` antes del envío gRPC (incluyendo `dispatchConfirmedAndWait`), corregir paréntesis SQL y mutaciones por lotes en ClickHouse, limitar/diferir snapshots UEBA exigiendo contexto anómalo en linaje (`BEN-13`), y construir un agregador real de incidentes correlacionados en `GET /api/v1/incidents` y `GET /api/v1/incidents/:id`.
- **Componentes afectados**: `cmd/server/{grpc_service,response_api,http_api}.go`, `pkg/server/storage/clickhouse.go`, `pkg/server/pipeline/ueba.go`, `pkg/server/ingest/service.go`.
- **Dependencias**: P0.3, P1.1.
- **Complejidad**: Media.
- **Criterio de aceptación**: `go test -race ./cmd/server/... ./pkg/...` sin carreras; `GET /api/v1/incidents` agrupa alertas correlacionadas con línea temporal, tácticas MITRE y resumen JEV.
- **Pruebas necesarias**: Tests de concurrencia gRPC, orden de auditoría e incidentes en `cmd/server`.

### P1.3 — Optimización de consumo de CPU/RAM en el agente Windows/Linux
- **Problema detectado**: `startBehaviorContainmentLoop` lee el PEB remoto de todos los procesos cada 2s, `BehaviorMonitor` nunca purga PIDs terminados y el arranque escanea con YARA cientos de procesos base sin límite de concurrencia.
- **Evidencia en código**: `cmd/agent/agent_behavior.go:64-89`, `pkg/agent/collectors/process_windows.go:17-75`, `pkg/agent/collectors/behavior_monitor.go:90-92`, `cmd/agent/agent_events.go:587-590`.
- **Consecuencia**: Incumplimiento de los objetivos `<2% CPU` y `<50 MB RAM`.
- **Solución técnica**: Crear `snapshotProcessesLight()` sin `PROCESS_VM_READ` ni lectura de PEB para el bucle de recursos de 2s, purgar PIDs inactivos en `BehaviorMonitor` y acotar los escaneos YARA con un semáforo de workers omitiendo procesos `Baseline` de directorios del sistema ya conocidos.
- **Componentes afectados**: `pkg/agent/collectors/{process_windows,process_linux,behavior_monitor}.go`, `cmd/agent/{agent_behavior,agent_events}.go`.
- **Dependencias**: Ninguna.
- **Complejidad**: Baja-Media.
- **Criterio de aceptación**: Cero llamadas `ReadProcessMemory` en el bucle de comportamiento de 2s; mapa de PIDs acotado a procesos vivos; concurrencia YARA limitada (`<= 2` workers).
- **Pruebas necesarias**: Tests unitarios en `pkg/agent/collectors` y `cmd/agent`.

---

## Fase P2 — Avanzadas (Persistencia Offline, Telemetría Extendida, Firma Extremo a Extremo e IA Asistiva)

### P2.1 — Cola local persistente y cifrada (WAL) en el agente y reintento en `EventWriter`
- **Problema**: Desconexiones prolongadas o reinicios del agente pierden hasta 5.120 eventos en RAM (`cmd/agent/agent_events.go:608`), y fallos transitorios de ClickHouse descartan lotes (`pkg/server/storage/writer.go:84`).
- **Solución**: Spool circular en disco cifrado con AES-256-GCM (DPAPI en Windows / clave `0600` en Linux) con confirmación de entrega y cola de backoff exponencial en `EventWriter`.
- **Complejidad**: Media · **Criterio de aceptación**: 0 eventos perdidos tras caída del servidor de 15 minutos y reinicio del agente.

### P2.2 — Certificados mTLS únicos por endpoint (enrolamiento CSR) y auto-actualización firmada con Ed25519 sobre HTTPS
- **Problema**: Clave privada `agent.key` compartida y actualización por HTTP comparando solo SHA-256 del mismo canal (`cmd/agent/agent_update.go`).
- **Solución**: Token de enrolamiento de un solo uso que emite certificado X.509 con `CN = host_id` / SAN URI, cliente HTTPS anclado a `ca.crt` y verificación obligatoria de firma Ed25519 (`pkg/common/signing.go`) sobre binarios, DLLs y bundles de reglas.
- **Complejidad**: Media-Alta · **Criterio de aceptación**: Un agente comprometido no puede abrir stream con otro `host_id`; binarios no firmados con la clave privada offline son rechazados aunque el servidor HTTP sea comprometido.

### P2.3 — Telemetría recursiva FIM/Tasks, PowerShell 7, sockets Netlink en Linux y recolección forense `collect`
- **Problema**: FIM no recursivo en `System32\Tasks`, falta canal `PowerShellCore/Operational`, ejecución de `ss -tanp` en Linux y ausencia de acción `collect`.
- **Solución**: `bWatchSubtree = true` en Windows FIM e `inotify` recursivo dinámico en Linux; suscripción a PowerShell 7; lectura directa de `NETLINK_SOCK_DIAG` + UDP en Linux; e implementación de `collect` (artefactos acotados: árbol de procesos, conexiones activas, entradas Autoruns/Tasks y metadatos PE firmados con manifiesto SHA-256).
- **Complejidad**: Media-Alta · **Criterio de aceptación**: Captura de tareas programadas anidadas, scripts `pwsh.exe` y paquetes de triaje forense verificables.

### P2.4 — Integración opcional de copiloto AI SOC sobre contratos JEV estrictos
- **Problema**: El analista carece de síntesis asistida multi-alerta e investigación guiada en el propio servidor.
- **Solución**: Conector opcional desacoplado (LLM local/corporativo con JSON Schema estricto) que consume exclusivamente objetos JEV ya verificados para resumir incidentes, proponer consultas `live_query` de solo lectura y redactar informes post-incidente con citas obligatorias de `event_id` y prohibición arquitectónica de disparar acciones sin política y aprobación humana.
- **Complejidad**: Media · **Criterio de aceptación**: 0 alucinaciones de IOCs (validador determinista post-respuesta rechaza cualquier referencia a `event_id`/hash inexistente) y funcionamiento 100% intacto del motor con IA desconectada.

---

## Fase P3 — Evolución (Sensores de Kernel, Multi-OS Completo y Escala Empresarial)

### P3.1 — Driver Minifilter/ELAM en Windows y sensor eBPF CO-RE / LSM en Linux
- **Objetivo**: Eliminar la ventana de evasión de procesos sub-milisegundo, capturar `process_access` (apertura de `lsass.exe`), `image_load`, `create_remote_thread`, atribuir PID exacto en cada operación de fichero (`IRP_MJ_WRITE` / `security_file_permission`), proteger al agente contra terminación (`ObRegisterCallbacks`) y permitir bloqueo pre-ejecución en línea.

### P3.2 — Agente nativo macOS (`EndpointSecurity` + `NetworkExtension`)
- **Objetivo**: Implementar `main_darwin.go` sobre el framework `EndpointSecurity` (`ES_EVENT_TYPE_AUTH_EXEC`, `NOTIFY_FORK`, `NOTIFY_OPEN`, `NOTIFY_KEXTLOAD`) y `NetworkExtension` para cobertura real de estaciones corporativas Apple.

### P3.3 — Arquitectura Multi-Tenant, RBAC con OIDC/SAML y Alta Disponibilidad Horizontal
- **Objetivo**: Migrar todos los almacenes `data/*.json` restantes (cuarentena, allowlist, auditoría de acciones, políticas fleet) a PostgreSQL transaccional con `tenant_id`, externalizar el enrutamiento de streams gRPC mediante bus distribuido (NATS/Redis Streams) para múltiples réplicas `sentinel-server`, e integrar autenticación OIDC con roles granulares (`viewer`, `Responder L1`, `Threat Hunter L2`, `Admin`, `Approver` 4-ojos).
