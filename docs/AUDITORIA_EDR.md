# Auditoría Técnica Integral de AlcazabaEDR (Sentinel)

> **Alcance**: Auditoría de arquitectura, telemetría de endpoint, motor de detección, correlación, gestión de falsos positivos, motor de respuesta, seguridad criptográfica/API, persistencia, rendimiento e interfaz (`cmd/`, `pkg/`, `rules/`, `scripts/`, `ui/`).
> **Principio rector**: No confundir código implementado con funcionalidad demostrada de extremo a extremo. Cada deficiencia documentada cita evidencia verificable en código (`archivo:línea`) y su impacto real en producción.

---

## 1. Diagnóstico Ejecutivo

AlcazabaEDR cuenta con una base funcional prometedora en Go (canal gRPC bidireccional con mTLS, ingesta unificada en `pkg/server/ingest`, almacenamiento dual ClickHouse + PostgreSQL, escáner YARA-X / Go en el agente y panel Next.js). Sin embargo, **no alcanza todavía el umbral de fiabilidad, precisión ni seguridad exigible a un EDR/XDR comercial de producción**.

La medición empírica sobre la línea base sin modificar mediante el laboratorio reproducible (`pkg/server/validation`, 52 escenarios: 32 amenazas en las 12 tácticas MITRE ATT&CK y 20 actividades empresariales legítimas) demuestra objetivamente los síntomas observados:

| Métrica de Línea Base (Antes de Transformación) | Valor Medido | Diagnóstico |
|---|---|---|
| **False Positive Rate (FPR)** | **70,00%** (14 / 20 escenarios benignos generan 23 alertas) | Inviable para un SOC real; fatiga inmediata del analista |
| **Precision** | **66,67%** | 1 de cada 3 detecciones positivas es errónea |
| **Recall (TPR)** | **87,50%** (28 / 32 amenazas; 4 falsos negativos ante evasión básica) | Ceguera ante renombrado de intérpretes, C2/exfiltración desde binarios temporales y persistencia SSH |
| **F1-Score** | **75,68%** | Penalizado severamente por sobre-alertado estático |
| **Throughput / Memoria del motor Sigma** | **38 eventos/s** · **1.327,08 MiB `TotalAlloc`** en ~120 eventos | Recompilación de `regexp.Compile` por patrón y evento (`sigma_match.go:317,477`) |
| **Suite de tests existente** | **2 paquetes en `FAIL`** (`pkg/agent/scanner`, `pkg/server/rules`) | Borrado sin confirmar de `rules/yara/yaraforge/yara-rules-core.yar` en el árbol de trabajo |

Más grave aún: existen **defectos críticos (P0) de seguridad y autodestrucción operativa** en el agente y el servidor —incluyendo bloqueo permanente del propio canal de gestión al aislar un host Windows, atribución de PID por adivinación que congela y mata procesos inocentes ante eventos de canario/entropía, escalado local de privilegios a `SYSTEM`/`root` y exposición de la clave maestra de administración en todos los endpoints— que deben corregirse antes de cualquier despliegue corporativo.

---

## 2. Auditoría por Subsistema (Código Implementado vs. Funcionalidad Real)

### 2.1. Agentes de Endpoint y Recopilación de Telemetría (`cmd/agent`, `pkg/agent`)

1. **Corrupción del `ParentProcessID` en ETW de Windows 10/11 (`pkg/agent/collectors/process_etw_windows.go:328-341`) — [P0]**
   - `parseProcessStartUserData` ignora `rec.EventHeader.EventDescriptor.Version` y asume el layout v1 (`ppid = buf[12:16]`, `image = buf[20:]`). En Windows 10/11 el proveedor `Microsoft-Windows-Kernel-Process` emite eventos **v3/v4**, donde `buf[4:12]` es `ProcessSequenceNumber` (8 bytes), `buf[12:20]` es `CreateTime` (`FILETIME`) y `ParentProcessID` reside en `buf[20:24]` seguido de `UserSID` de longitud variable.
   - **Consecuencia**: En tiempo real por ETW, todos los procesos reciben un `PPID` corrupto (los 32 bits bajos de `CreateTime`), rompiendo la resolución de `ParentName`/`ParentPath` (`process.go:217-229`), inutilizando las reglas de linaje padre-hijo y rompiendo el filtro `isControlledAgentChild` (`cmd/agent/agent_events.go:420-425`) que debía evitar que el agente se alerte a sí mismo.

2. **Proveedores ETW de DNS y Registro en Windows 100% inoperativos (`pkg/agent/collectors/process_etw_windows.go:410-433`) — [P0]**
   - `EnableTraceEx2` pasa `MatchAnyKeyword = 0x10` a `Microsoft-Windows-DNS-Client` (cuyos eventos 3006/3008 usan `0x8000000000000000`) y `0x0f` (`CloseKey`/`QuerySecurityKey`) a `Microsoft-Windows-Kernel-Registry` (cuyos eventos `CreateKey=1`, `SetValueKey=5`, `DeleteValueKey=6` requieren `0x1000 | 0x100 | 0x200`).
   - **Consecuencia**: **Cero eventos DNS ni de modificación de Registro llegan jamás por ETW**. En Windows la visibilidad DNS cae al polling cada 5s de la caché indocumentada `DnsGetCacheDataTable` (`url_monitor_windows.go:31-76`), donde el **`PID` es siempre `0`**, el proceso es `""` y además existe una **fuga de memoria nativa C-heap** cuando la caché supera 2.048 entradas (`DnsFree` deja de invocarse en el resto de la lista enlazada en `url_monitor_windows.go:62-74`). En Linux no existe colector DNS alguno.

3. **Atribución de PID por adivinación en Canarios y Entropía Ransomware (`pkg/agent/collectors/canary.go:196-202`, `ransomware_entropy.go:467-473`) — [P0]**
   - Ni `ReadDirectoryChangesW` (Windows) ni `inotify` (Linux) informan qué PID modificó un fichero. Para rellenar el campo `PID`, ambos monitores llaman a `writerLookup(10 * time.Second)` (`behavior_monitor.go:261-281`) y asignan **`writers[0]` (el proceso de todo el sistema operativo que más bytes haya escrito a disco en los últimos 10 segundos)**.
   - Acto seguido, `cmd/agent/agent_events.go:319-321` ejecuta `maybeLocalSuspend` (`NtSuspendProcess` / `SIGSTOP`) sobre el árbol de `writers[0]` en el endpoint, y el servidor en su modo por defecto (`smart_quarantine`, `cmd/server/prevention_policy.go:50-53, 487-500`) **mata el proceso `writers[0]` y envía su ejecutable a cuarentena**. Si un usuario o script borra un canario (0 bytes de escritura) mientras PostgreSQL, SQL Server, OneDrive o el compilador escriben en segundo plano, el EDR congela y destruye la base de datos o aplicación legítima.

4. **Duplicación de procesos y tormenta de `ReadProcessMemory` cada 2 segundos (`process_etw_windows.go:252-265`, `process_realtime_linux.go:130-137`, `cmd/agent/agent_behavior.go:64-89`) — [P1]**
   - Los manejadores en tiempo real actualizan `c.snapshot` pero **no `c.last`**, reemitiendo todos los procesos vivos en el barrido periódico de 30s. Además, en el arranque (`Baseline = true`), el agente envía los ~200 procesos preexistentes con `Timestamp = time.Now()` (`agent_events.go:41-60`) y lanza cientos de goroutines concurrentes sin límite para escanearlos con YARA (`agent_events.go:587-590`).
   - Cada **2 segundos**, `startBehaviorContainmentLoop` invoca `snapshotProcesses()`, que abre todos los procesos del sistema con `PROCESS_VM_READ` y ejecuta lecturas remotas de memoria sobre el PEB (`process_windows.go:229-283`) únicamente para leer `CommandLine` y descartarlo inmediatamente.
   - En Linux, `network_linux.go:15` ejecuta `ss -tanp` cada 5s (17.280 subprocesos/día que disparan eventos `PROC_EVENT_EXEC`), `parseProcUser` (`process_linux.go:157-166`) lee el Real UID (`fields[1]`) en lugar del Effective UID (`fields[2]`, ocultando escaladas SUID), y `process_linux.go:142` recorta `" (deleted)"` en vez de hashear `/proc/<pid>/exe` directamente.

5. **Cobertura real por sistema operativo (`cmd/agent`)**
   - **Windows**: Soportado, con brechas críticas en offsets/keywords ETW, FIM no recursivo (`bWatchSubtree = false` en `fim_windows.go:52`, invisible ante `System32\Tasks\Microsoft\*`), y ceguera ante PowerShell 7 (`PowerShellCore/Operational` no suscrito en `winlog_windows.go:46-50`).
   - **Linux**: Soportado, pero los binarios publicados compilan con `CGO_ENABLED=0` sin `-tags yarax` (`Makefile:15`, `.github/workflows/release.yml:63`), por lo que **nunca usan YARA-X** sino el motor Go básico `O(reglas * tamaño)` sin módulos `elf`/`pe`/`math` (`pkg/agent/scanner/yara_engine.go`). Canarios visibles sin ocultar (`canary_other.go:5`) e `inotify` limitado a profundidad 1 (`dirwatch_linux.go:31-40`).
   - **macOS (`darwin`)**: **Inexistente (0%)**. A pesar de figurar en `pkg/agent/platform/platform.go:13` y `README.md:147`, `GOOS=darwin go build ./cmd/agent` falla en compilación por ausencia de `main_darwin.go` y colectores de procesos/red.

---

### 2.2. Motor de Detección, Reglas Sigma, Correlación y Falsos Positivos (`pkg/server/detection`, `pkg/server/pipeline`)

1. **Auditoría cuantitativa de las 3.085 reglas Sigma (`rules/sigma`) — Ilusión de cobertura y filtros rotos — [P0]**
   - De los **3.085 ficheros YAML** cargados desde SigmaHQ:
     - **1.071 reglas (34,7%)** pertenecen a categorías de `logsource` jamás producidas por el agente (`image_load`: 99, `application`: 58, `ps_module`: 33, `proxy`: 29, `process_access`: 23, `pipe_created`: 17, `create_remote_thread`: 11, `driver_load`: 10, más 735 sin categoría de Cloud/Okta/EventID).
     - **703 reglas evaluables** exigen en selectores positivos campos que `eventToMap` (`sigma.go:646-745`) **nunca puebla**: `OriginalFileName` (576 reglas), `ParentCommandLine` (86), `Description` (81), `Product` (50), `Initiated` (43), `DestinationHostname` (31), `IntegrityLevel`, `CurrentDirectory`, `Company`. Consecuencia: cualquier atacante que renombre `certutil.exe` o `regsvr32.exe` evade las 576 reglas basadas en `OriginalFileName`.
     - **42 reglas evaluables contienen negaciones rotas (`and not filter_*`)**: cuando un filtro legítimo depende de un campo no recolectado (p. ej. `ParentCommandLine` en `proc_creation_win_conhost_uncommon_parent.yml` o `DestinationHostname`/`Initiated` en reglas de red), `matchField` devuelve `false` (`sigma_match.go:233`) y `not false` evalúa a **`true`**, disparando falsos positivos sistemáticos (demostrado empíricamente en `BEN-15`).
     - **8 reglas evaluables comprueban `Campo: null`** sobre metadatos no recolectados (`OriginalFileName: null`, `CurrentDirectory: null`, `Company: null`), donde `sigma_match.go:217-220` evalúa `!present` como **`true` universal**.
     - **Contaminación entre tipos de evento**: `powershell_scriptblock` se transporta como `EVENT_TYPE_PROCESS`, por lo que `matchesLogSource` (`sigma.go:516-517`) evalúa las 1.341 reglas de `process_creation` contra fragmentos de código PowerShell (demostrado en `BEN-05` y `ATK-05`).

2. **Reglas Builtin (`pkg/server/detection/sigma_builtin.go`) defectuosas o muertas — [P0]**
   - `edr-001` (`high`): usa lista de keywords libres `*powershell.exe*`/`*cmd.exe*` y dispara alerta `HIGH` ante cualquier `-nop` o `bypass` (bloqueando flujos legítimos de VS Code, npm, Winget o scripts firmados; demostrado en `BEN-04` y `BEN-20`).
   - `edr-007` (`critical`): busca las subcadenas libres `*lsass*` y `*dumping*` en todo el texto del evento (`joinSigmaText`). Cualquier proceso hijo legítimo de `lsass.exe` (`efsui.exe`), cualquier navegador Chrome/Edge con `--enable-crash-dumping` o cualquier backup `pg_dump` hacia una ruta con `"dumping"` dispara una alerta **CRITICAL de robo de credenciales** (demostrado en `BEN-07`, `BEN-08`, `BEN-09`).
   - `edr-008` (`high`): define el selector `lateral_movement_args` (`*process*call*`, `*create*`) pero **olvida incluirlo en `Condition: "wmi_process"`** (`sigma_builtin.go:143`). Cualquier consulta inocua `wmic os get caption` dispara movimiento lateral `HIGH` (demostrado en `BEN-06`).
   - `edr-010` (`high`): declarada en `network_connection` buscando patrones de texto como `*exfil*`; jamás ve DNS pero sí dispara falsamente cuando el nombre de un proceso contiene `exfil` en una conexión TCP (`ATK-23b`).
   - `edr-014` (`medium`): alerta siempre que `explorer.exe` inicia `cmd.exe`, `powershell.exe` o `rundll32.exe` (abrir una terminal desde el menú Inicio o abrir el Panel de Control; demostrado en `BEN-01`, `BEN-02`, `BEN-03`).
   - `edr-018` (`critical`): alerta `CRITICAL` ante cualquier aparición aislada de `FromBase64String` en PowerShell (`BEN-05`).
   - `edr-009` (`scheduled_task`), `edr-011` (`dll_loading`) y `edr-013` (`file_access`) están **100% muertas** (`matchesLogSource` jamás acepta sus categorías).

3. **Correlación y UEBA rotos (`pkg/server/pipeline/correlation.go`, `sequence.go`, `baseline.go`, `ueba.go`) — [P0/P1]**
   - `CorrelatorImpl` (`correlation.go:60-66, 94-137`) agrupa por igualdad de nombre de ejecutable (`a.Process.Name == b.Process.Name`) sin seguir `PPID -> PID`, no llama a `remember()` cuando hay correlación y hashea todo el slice `recentEvents`, produciendo **`CorrelationID` distintos para eventos de la misma cadena**.
   - `SequenceCorrelator` (`sequence.go:109-140, 175-203`): ni `seq-office-shell-net` ni `seq-discovery-exfil` comprueban que el `PID` de la conexión de red pertenezca al proceso sospechoso o a su árbol de descendientes. Ejecutar `whoami.exe` en una terminal mientras Chrome navega por HTTPS dispara una alerta `HIGH` de exfiltración (`BEN-10`), y una extensión NativeMessaging de Chrome mientras Teams está conectado dispara una alerta `CRITICAL` (`BEN-11`).
   - `BaselineCheckerImpl` (`baseline.go:68-77`) mezcla todos los hosts de la flota en la misma clave (no incluye `HostID`) y su resultado `baseline_deviation` (`pipeline.go:173`) **no es leído por ningún componente**.
   - `UEBAEngine` (`ueba.go:284, 305`, `ingest/service.go:266, 309`) da por finalizado el aprendizaje de linaje tras solo 50 procesos (~10 segundos de vida de un host), disparando alertas `HIGH` cuando Outlook abre `msedgewebview2.exe` (`BEN-13`); recibe `-1, -1` fijos para disco y red; nunca carga desde PostgreSQL al arrancar (`postgres/ueba.go` no tiene `SELECT`); y reescribe síncronamente todo `data/ueba_baselines.json` bajo mutex en cada evento de recursos.

4. **Exclusiones y Listas Blancas desconectadas del motor de detección (`pkg/server/response/response.go:270-350`) — [P0]**
   - Las entradas en `allowlist.json` solo se consultan en `URLReputationEngine` y `EvaluateAutoPrevention`, **nunca al generar alertas Sigma, Heurísticas, Secuenciales, UEBA, FIM o YARA** (demostrado en `BEN-20`).
   - `IsAllowedCtx` lee y deserializa `data/allowlist.json` desde disco sin mutex en cada consulta DNS/URL, y `AddToAllowlist` descarta silenciosamente segundas reglas acotadas sobre un mismo indicador (`response.go:347-350`).
   - En la UI (`AlertDetailModal.tsx:394`), el botón `"Falso positivo…"` está oculto si la alerta no contiene un dominio/URL, dejando al analista sin flujo de exclusión acotada en el >90% de alertas de endpoint.

---

### 2.3. Respuesta, Seguridad de Plataforma, Almacenamiento e IA (`cmd/server`, `pkg/server`, `ui`)

1. **Autobloqueo irreversible al aislar hosts Windows (`cmd/agent/main_windows.go:310-332`) — [P0]**
   - `isolateHost` crea una regla `Allow Server` (`action=allow`) y una regla `Block All Out` (`dir=out action=block remoteip=any`) en `netsh advfirewall`. En Windows Filtering Platform (WFP), **las reglas `block` explícitas siempre prevalecen sobre las reglas `allow`**. En el instante en que se ejecuta `isolate` (manualmente o automáticamente en modo `strict_containment`), el agente corta su propio stream gRPC con el servidor y jamás puede recibir `unisolate`.
   - En Linux (`cmd/agent/main_linux.go:55-66`), `exec.Command("nft", script)` pasa un script multilínea como un único argumento CLI en lugar de `nft -f -`, carece de cadena `input`, ignora IPv6 y bloquea renovaciones DHCP.

2. **Ausencia de protección de `C:\Windows\System32` en cuarentena Windows y bloqueo de IPs de CDN (`cmd/agent/main_windows.go:270-275`, `agent_web_email_block.go:171-221`) — [P0/P1]**
   - `SafetyConfig` en `pkg/server/actions/manager.go:29-159` es **código muerto** (0 llamadores). En Windows, `protectedQuarantinePath` solo protege la carpeta del propio binario de Sentinel, permitiendo poner en cuarentena binarios del sistema operativo en `C:\Windows\System32`.
   - `blockDomainOrURL` resuelve por DNS el dominio y añade bloqueos permanentes de IP en el firewall del SO (`blockIPFn`, afectando IPs compartidas de Cloudflare/Fastly) que `unblockDomainOrURL` jamás elimina, mientras que la modificación de `hosts` provoca una auto-alerta `CRITICAL` en el propio FIM del agente (`fim.go:60`). Tampoco existe acción `unblock` para IPs ni validación contra la propia IP del servidor Sentinel.

3. **Vulnerabilidades críticas de seguridad y control de acceso (`deploy_api.go`, `auth.go`, `grpc_service.go`, `agent_ui.go`, `yarax_windows.go`) — [P0]**
   - **Clave maestra única expuesta en todos los endpoints**: `deploy_api.go:348` instala `SENTINEL_API_KEY` como variable de entorno `Machine` en Windows (legible por cualquier usuario local sin privilegios), en `/etc/systemd/system/sentinel-agent.service` (`0644`) y en `NEXT_PUBLIC_API_KEY`. Al no existir separación de roles agente vs. administrador (`auth.go:17-32`), cualquier usuario local puede subir un paquete a `/api/v1/fleet/packages/upload` y ejecutarlo como `SYSTEM`/`root` en toda la flota (`/api/v1/fleet/jobs`) o borrar ClickHouse (`DELETE /api/v1/data/clear`).
   - **Clave privada mTLS compartida y spoofing de `host_id`**: `GET /api/v1/deploy/certs/agent.key` distribuye una única clave privada por HTTP plano y `verifyAgentIdentity` (`grpc_service.go:178-180`) desactiva la comprobación de identidad cuando `CN == "sentinel-agent"` (el valor por defecto de `scripts/generate_certs.go:160`), además de no validar `event.HostId` tras el primer mensaje del stream.
   - **Escalado local de privilegios a `SYSTEM`/`root` en el agente**: la consola local `http://127.0.0.1:18443/` (`cmd/agent/agent_ui.go:59, 89-97`) entrega en HTML el `X-Sentinel-Local-Token` a cualquier proceso local, permitiendo restaurar archivos en cuarentena hacia cualquier `target_path` privilegiado (`C:\Windows\System32\...` o `/etc/cron.d/...`). Adicionalmente, `findYaraXDLL()` (`pkg/agent/scanner/yarax_windows.go:126-170`) busca `yara_x_capi.dll` en rutas escribibles por usuarios (`C:\deploy`, `C:\ProgramData\deploy`, `C:\third_party\...`).

4. **Condiciones de carrera en gRPC y auditoría, gestión de incidentes ficticia y ausencia de IA real — [P1/P2]**
   - `AgentStreamManager.SendAction` (`cmd/server/grpc_service.go:78-88`) invoca `stream.Send(action)` concurrentemente sin mutex por stream, violando el contrato de `grpc.ServerStream`.
   - `ExecuteAction` y `dispatchAutoAction` envían la orden gRPC **antes** de guardar `SaveResponseAction` (`response_api.go:462-483`), provocando pérdida de registros de cuarentena y estado `mitigated` en redes de baja latencia; `dispatchConfirmedAndWait` no audita ninguna acción.
   - `GET /api/v1/incidents` (`cmd/server/http_api.go:324-334`) es un **stub estático hardcodeado**; `collect` en `agent.proto:109` no está implementado (`actions/manager.go:550` es código muerto que crea un archivo de 0 bytes).
   - `GetEventStats` en ClickHouse (`pkg/server/storage/clickhouse.go:442`) sufre un bug de precedencia SQL `OR`/`AND` que escanea toda la tabla histórica cuando `host_id != ''`.
   - **Inventario real de IA**: No existe ningún modelo LLM, ML ni motor de decisión estructurado en el código (`pkg/server/ml` fue eliminado; la única función relacionada es `formatAlertForAI` en `ui/src/lib/utils.ts:156`, que copia texto al portapapeles). `GenerateScoreBreakdown` (`pkg/server/response/response.go:705-738`) inventa porcentajes sintéticos (`0.4`, `0.3`) que ni siquiera suman la puntuación real.

---

## 3. Catálogo Consolidado de Deficiencias Clasificadas (`P0` – `P3`)

| ID | Prioridad | Subsistema | Deficiencia Verificada | Evidencia Principal |
|---|---|---|---|---|
| **DEF-01** | **P0** | Motor Sigma | Recompilación de `regexp` por evento/patrón (38 ev/s, 1,32 GiB alloc) y filtros negativos/null rotos sobre campos no recolectados | `pkg/server/detection/sigma_match.go:217,233,317,477` |
| **DEF-02** | **P0** | Reglas Builtin | Falsos positivos masivos en `edr-001`, `edr-007` (`*lsass*`/`*dumping*`), `edr-008` (condición incompleta), `edr-010`, `edr-014`, `edr-018` y 3 reglas muertas | `pkg/server/detection/sigma_builtin.go:10-458` |
| **DEF-03** | **P0** | Correlación | `SequenceCorrelator` sin vínculo de árbol de procesos (`PID`/`PPID`) y `CorrelatorImpl` generando IDs inestables por nombre | `pkg/server/pipeline/sequence.go:109,175`, `correlation.go:60,94` |
| **DEF-04** | **P0** | Exclusiones FP | `AllowlistEntry` no suprime alertas EDR, lectura de disco sin mutex por evento y descarte de ámbitos múltiples | `pkg/server/response/response.go:270,347`, `ingest/service.go` |
| **DEF-05** | **P0** | Respuesta Agente | Atribución de PID por adivinación (`writers[0]`) en canarios/entropía congela y mata procesos inocentes | `pkg/agent/collectors/canary.go:197`, `ransomware_entropy.go:468`, `agent_events.go:320` |
| **DEF-06** | **P0** | Contención Red | `isolateHost` en Windows bloquea permanentemente el canal gRPC con el servidor (`block` prevalece sobre `allow` en WFP) y `nft` roto en Linux | `cmd/agent/main_windows.go:320-331`, `main_linux.go:55-66` |
| **DEF-07** | **P0** | Seguridad Respuesta | Cuarentena en Windows permite borrar binarios de `C:\Windows\System32`; `block` puede bloquear la IP del servidor y no tiene `unblock` | `cmd/agent/main_windows.go:270-301`, `agent_web_email_block.go:172` |
| **DEF-08** | **P0** | Seguridad Agente | Escalado local a `SYSTEM`/`root` vía token expuesto en `127.0.0.1:18443` + `restore` arbitrario y DLL planting en `yara_x_capi.dll` | `cmd/agent/agent_ui.go:59,89`, `pkg/agent/scanner/yarax_windows.go:126` |
| **DEF-09** | **P0** | Seguridad API/gRPC | `SENTINEL_API_KEY` global expuesta en endpoints sin separación de rol agente/admin + validación de `host_id` incompleta en `Stream` | `cmd/server/auth.go:17`, `deploy_api.go:348`, `grpc_service.go:178,326` |
| **DEF-10** | **P0** | Telemetría ETW | Offset `PPID` v1 erróneo en Windows 10/11 ETW v3/v4, keywords ETW DNS/Registry muertos y fuga C-heap en `DnsGetCacheDataTable` | `pkg/agent/collectors/process_etw_windows.go:328,410`, `url_monitor_windows.go:62` |
| **DEF-11** | **P1** | Detección / JEV | Ausencia de clasificación calibrada (`legitimate`/`anomalous`/`suspicious`/`malicious`) y de modelo explicable JEV verificable | `pkg/server/pipeline/scorer.go`, `pkg/server/ingest/service.go` |
| **DEF-12** | **P1** | Fiabilidad gRPC/DB | Race condition en `stream.Send()`, `Send` antes de `SaveResponseAction`, precedencia SQL en ClickHouse y `GET /api/v1/incidents` ficticio | `cmd/server/grpc_service.go:78`, `response_api.go:462`, `clickhouse.go:442`, `http_api.go:324` |
| **DEF-13** | **P1** | Rendimiento Agente | Tormenta de `ReadProcessMemory` en todo el SO cada 2s, duplicados ETW/poll cada 30s, UEBA escribiendo JSON por evento y UID efectivo en Linux | `cmd/agent/agent_behavior.go:64`, `process_linux.go:142,157`, `ueba.go:284` |
| **DEF-14** | **P2** | Telemetría Avanzada | Cola persistente cifrada en disco del agente ante desconexiones, FIM recursivo en `Tasks\*`, PowerShell 7 (`PowerShellCore`) y DNS en Linux | `cmd/agent/agent_events.go`, `pkg/agent/collectors/fim_windows.go`, `winlog_windows.go` |
| **DEF-15** | **P2** | Seguridad Update | Firma criptográfica Ed25519 extremo a extremo de binarios de auto-actualización y certificados mTLS individuales por host (CSR/EST) | `cmd/agent/agent_update.go`, `cmd/server/deploy_api.go` |
| **DEF-16** | **P3** | Evolución XDR | Sensor kernel/eBPF LSM (telemetría `process_access`, `image_load`, `create_remote_thread`), soporte nativo macOS EndpointSecurity y RBAC OIDC multi-tenant | `pkg/agent/platform`, `cmd/server` |
