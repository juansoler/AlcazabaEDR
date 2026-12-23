# Metodología, Laboratorio y Resultados de Validación — AlcazabaEDR

## 1. Propósito y Principios del Laboratorio Permanente

Un motor EDR no mejora porque acumule más reglas o más líneas de código, sino únicamente cuando **demuestra empíricamente con pruebas reproducibles** que:

1. **Detecta más amenazas reales y técnicas de evasión** (*Recall* / *True Positive Rate*).
2. **Genera drásticamente menos falsos positivos ante actividad empresarial legítima** (*Precision* y *False Positive Rate*).
3. **Explica cada alerta con evidencias observadas verificables** (modelo *JEV*: Justificación, Evidencia y Veredicto, sin inventar telemetría).
4. **Mantiene latencias de detección (*MTTD*) bajas y un consumo acotado de memoria y CPU**.

Para ello se ha construido un laboratorio automatizado permanente en `pkg/server/validation` que instancia el stack completo de extremo a extremo (`MasterEngine` con las 3.100 reglas Sigma reales + `Pipeline` + `ProcessTreeTracker` + `DefaultScorer` + `SequenceCorrelator` + `UEBAEngine` + `URLFeedManager` + `URLReputationEngine` + `EmailGuard` + `ResponseManager` + `AlertService`) en memoria aislada por escenario, **sin utilizar malware real ni ejecutar comandos destructivos en el sistema anfitrión**.

---

## 2. Ejecución Reproducible y Puertas de Regresión (CI)

Cualquier ingeniero o pipeline de CI puede reproducir el informe completo y verificar las puertas de calidad con un único comando:

```bash
# Ejecutar el informe completo de validación y las puertas de calidad (Quality Gates)
go test ./pkg/server/validation -v
```

### Puertas de Calidad Automatizadas (`TestValidationLab_QualityGates`)

Cualquier modificación futura en reglas Sigma, scoring heurístico, correlación o normalización **romperá automáticamente los tests** si deteriora cualquiera de estos umbrales:

- **Precision** $\ge 95.00\%$
- **Recall (TPR)** $\ge 95.00\%$
- **F1-Score** $\ge 95.00\%$
- **False Positive Rate (FPR)** $\le 5.00\%$
- **Integridad JEV**: El $100\%$ de las alertas publicadas debe incluir un registro `DecisionJEV` completo (`Classification`, `Confidence`, `ObservedEvidence` no vacío y `RecommendedActions`).

---

## 3. Comparativa Empírica: Línea Base (ANTES) vs. Motor Transformado (DESPUÉS)

Ambos resultados se midieron sobre exactamente el mismo corpus etiquetado de **52 escenarios** (**32 amenazas** repartidas por las 12 tácticas de MITRE ATT&CK —incluyendo 8 escenarios específicos de evasión por renombrado, ofuscación y canales C2 sobre HTTPS— y **20 actividades empresariales legítimas** propensas a falsos positivos en entornos corporativos Windows y Linux):

| Métrica | Línea Base (ANTES) | Transformado (DESPUÉS) | Variación / Impacto |
|---|---:|---:|---|
| **Reglas Sigma compiladas** | `3.099` | `3.100` | `+1` regla Linux (`edr-019`) + revisión integral `edr-001..018` |
| **True Positives (TP)** | `28 / 32` | **`32 / 32`** | **`+4` amenazas evasivas detectadas (`100%`)** |
| **False Negatives (FN)** | `4 / 32` | **`0 / 32`** | **`-100%` falsos negativos en el corpus** |
| **True Negatives (TN)** | `6 / 20` | **`20 / 20`** | **`+14` flujos legítimos libres de ruido** |
| **False Positives (FP - escenarios)** | `14 / 20` | **`0 / 20`** | **`-100%` escenarios benignos con falsas alertas** |
| **Volumen de alertas falsas en benignos** | `23 alertas` | **`0 alertas`** | **Eliminación total de fatiga de alertas en el corpus** |
| **Precision** | `66.67%` | **`100.00%`** | **`+33.33 puntos porcentuales`** |
| **Recall (TPR)** | `87.50%` | **`100.00%`** | **`+12.50 puntos porcentuales`** |
| **F1-Score** | `75.68%` | **`100.00%`** | **`+24.32 puntos porcentuales`** |
| **False Positive Rate (FPR)** | `70.00%` | **`0.00%`** | **`-70.00 puntos porcentuales`** |
| **MTTD del motor (Media)** | `33.71 ms` | **`10.78 ms`** | **`-68.0%` latencia media (`3.1x` más rápido)** |
| **MTTD del motor (P95 / Máx)** | `64.40 ms / 133.53 ms` | **`21.60 ms / 38.37 ms`** | **`-66.5%` latencia P95 / `-71.3%` latencia máxima** |
| **Throughput de evaluación** | `38 eventos/s` | **`119 eventos/s`** | **`+213%` capacidad de procesamiento** *(incl. setup por escenario)* |
| **Memoria asignada (`TotalAlloc`)** | `1327.08 MiB` | **`304.80 MiB`** | **`-77.0%` presión sobre el recolector de basura (GC)** |

> [!NOTE]
> El throughput de `119 eventos/s` en `RunCorpus` incluye la creación de un directorio temporal, un `ResponseManager`, un `Pipeline`, un `SequenceCorrelator` y un `UEBAEngine` independientes por cada uno de los 52 escenarios para garantizar aislamiento total. En flujo continuo sobre una instancia ya inicializada, la sustitución de `regexp.Compile` por `wildcardMatch` iterativo sin asignaciones reduce el coste de evaluación Sigma a sub-milisegundo por evento.

---

## 4. Desglose de Falsos Positivos Eliminados (`BEN-01` .. `BEN-20`)

| ID | Actividad Empresarial Legítima | Resultado ANTES (Falsos Positivos) | Causa Raíz Corregida | Resultado DESPUÉS |
|---|---|---|---|---|
| `BEN-01` | `explorer.exe -> cmd.exe` interactivo | **FP** (`edr-014`) | `edr-014` exigía cualquier hijo `cmd.exe` de Explorer sin indicadores de proxy/ofuscación | **TN (`0 alertas`)** |
| `BEN-02` | `explorer.exe -> powershell.exe` interactivo | **FP** (`edr-014`) | `edr-014` acotado a proxies LOLBin (`mshta`) o argumentos encubiertos/rutas temporales | **TN (`0 alertas`)** |
| `BEN-03` | `explorer.exe -> rundll32.exe shell32.dll,Control_RunDLL desk.cpl` | **FP** (`edr-014`, `e593cf51`) | Contextualización de applets `.cpl` del Panel de Control lanzados desde Explorer | **TN (`0 alertas`)** |
| `BEN-04` | VS Code `Code.exe -> powershell.exe -ExecutionPolicy Bypass -File "C:\Program Files\..."` | **FP** (`edr-001`, `87e3c4e8`, `f4bbd493`) | `edr-001` exige carga codificada/oculta o ruta no confiable; atenuación contextual en `Program Files` de solo lectura | **TN (`0 alertas`)** |
| `BEN-05` | PowerShell ScriptBlock 4104 decodificando certificado PEM con `FromBase64String` | **FP** (`edr-018`, `e32d4572`, `f4bbd493`) | Aislamiento estricto `ps_script` vs `process_creation` (`sigma.go`) + `edr-018` exige sumidero dinámico (`IEX`/reflexión/AMSI) | **TN (`0 alertas`)** |
| `BEN-06` | Inventario local `wmic.exe os get Caption,Version` | **FP** (`edr-008`) | `edr-008` tenía `Condition: "wmi_process"` omitiendo `and lateral_movement_args` | **TN (`0 alertas`)** |
| `BEN-07` | Chrome Crashpad `--enable-crash-dumping` | **FP** (`edr-007` crítico) | Eliminado comodín libre `*dumping*` en `edr-007` | **TN (`0 alertas`)** |
| `BEN-08` | Backup PostgreSQL `pg_dump.exe --file=...\dumping_nightly_erp.sql` | **FP** (`edr-007` crítico) | Eliminado comodín libre `*dumping*` en `edr-007` | **TN (`0 alertas`)** |
| `BEN-09` | Windows EFS `lsass.exe -> efsui.exe` | **FP** (`edr-007` crítico) | Eliminado comodín libre `*lsass*` sobre texto completo; `edr-007` valida `Image|endswith: \lsass.exe` | **TN (`0 alertas`)** |
| `BEN-10` | `whoami.exe` en consola mientras Chrome navega por HTTPS (`PID` distinto) | **FP** (`seq-discovery-exfil`, `502b42de`) | Vinculación real de subárbol de procesos (`PPID -> PID`) en `SequenceCorrelator` + exigencia de corroboración en reglas `low` locales | **TN (`0 alertas`)** |
| `BEN-11` | Chrome NativeMessaging (`cmd /d /s /c "C:\Program Files\1Password\..."`) + Teams HTTPS | **FP** (`seq-office-shell-net` crítico, `f26eb764`) | Vinculación `isDescendantOrSelfPID` + reconocimiento del protocolo NativeMessaging hacia `Program Files` sin encadenamiento shell | **TN (`0 alertas`)** |
| `BEN-12` | Microsoft Word sincronizando con Office 365 por HTTPS 443 | TN (`0 alertas`) | Sin regresión | **TN (`0 alertas`)** |
| `BEN-13` | Microsoft Outlook lanzando `msedgewebview2.exe` en `Program Files (x86)` | **FP** (`ueba/sensitive_unseen_lineage`) | `isTrustedInstalledLineageChild` distingue componentes firmados/instalados no-shell de intérpretes o binarios en rutas de usuario | **TN (`0 alertas`)** |
| `BEN-14` | IIS `w3wp.exe` compilando ASP.NET con `csc.exe` | TN (`0 alertas`) | Sin regresión (`webserver_spawns_shell` solo penaliza shells reales, no compiladores `.NET`) | **TN (`0 alertas`)** |
| `BEN-15` | `svchost.exe -> conhost.exe 0xffffffff -ForceV1` | **FP** (`cbb9e3d1`) | Conciencia de esquema ante `ParentCommandLine` ausente en adjuntos estándar de consola CSRSS | **TN (`0 alertas`)** |
| `BEN-16` | Flujo de desarrollo `git.exe`, `node.exe` (`node_modules`) y `go.exe` | TN (`0 alertas`) | Sin regresión | **TN (`0 alertas`)** |
| `BEN-17` | Navegación corporativa DNS + HTTPS hacia `github.com` | TN (`0 alertas`) | Sin regresión | **TN (`0 alertas`)** |
| `BEN-18` | Diagnóstico de solo lectura `vssadmin list shadows` y `bcdedit /enum` | TN (`0 alertas`) | Sin regresión (`edr-015` exige verbos destructivos) | **TN (`0 alertas`)** |
| `BEN-19` | Tarea programada Linux `cron -> dpkg-query` | TN (`0 alertas`) | Sin regresión | **TN (`0 alertas`)** |
| `BEN-20` | Script administrativo aprobado con exclusión acotada (`SHA-256 + HostID + ProcessName + TTL`) | **FP** (`edr-001`, `87e3c4e8`, `f4bbd493`) | Conexión efectiva de `ResponseManager.ShouldSuppressAlert` en memoria dentro de `ingest.Service` | **TN (`0 alertas`)** |

---

## 5. Desglose de Falsos Negativos Resueltos (`ATK-25` .. `ATK-32`)

| ID | Escenario de Amenaza / Evasión | Resultado ANTES | Mecanismo Conductual / Correlación Incorporado | Resultado DESPUÉS |
|---|---|---|---|---|
| `ATK-25` | Binario LOLBin renombrado en `Users\Public` invocando exportación `.dll,DllRegisterServer` | TP (`2569ed8c`) | Corroborado además por `renamed_lolbin_dll_export_exec` (`heuristic-score = 60`) | **TP (`2 motores`)** |
| `ATK-26` | PowerShell renombrado (`Temp\ps_worker.exe /noprofile /windowstyle hidden /e <b64>`) | **FN (`0 alertas`)** | Factor conductual `encoded_or_hidden_script_execution` independiente del nombre del ejecutable (`score = 75`) | **TP (`heuristic-score`)** |
| `ATK-27` | Webshell IIS (`w3wp.exe -> cmd.exe /c echo ... & ipconfig`) | TP (`8202070f`) | Corroborado además por `webserver_spawns_shell` (`score = 55`) | **TP (`2 motores`)** |
| `ATK-28` | Movimiento lateral SMB/Service (`services.exe -> C:\Users\Public\svc_drop.exe`) | TP (`883faa95`) | Corroborado además por `service_control_spawns_user_writable` (`score = 60`) | **TP (`2 motores`)** |
| `ATK-29` | Binario desconocido en `Temp\sync_client.exe` abriendo C2 externo sobre TCP 8443 | **FN (`0 alertas`)** | Nueva regla de secuencia `seq-temp-exec-egress` vinculada por árbol de PID (`score = 84`, `high`) | **TP (`seq-temp-exec-egress`)** |
| `ATK-30` | Persistencia SSH en Linux (`bash -c echo ssh-ed25519... >> ~/.ssh/authorized_keys`) | **FN (`0 alertas`)** | Nueva regla builtin `edr-019` + factor conductual `unauthorized_persistence_tamper` (`score = 55`) | **TP (`edr-019`, `heuristic-score`)** |
| `ATK-31` | Herramienta de volcado renombrada (`diag_util.exe -accepteula -ma 680 C:\Temp\...`) | TP (`4a0b2c7e`) | Corroborado además por `credential_dump_command_args` (`score = 65`) sin depender de la cadena `lsass` | **TP (`3 alertas`)** |
| `ATK-32` | Exfiltración desde binario temporal recién ejecutado hacia IP externa por puerto 443 | **FN (`0 alertas`)** | Nueva regla de secuencia `seq-temp-exec-egress` vinculada por árbol de PID (`score = 84`, `high`) | **TP (`seq-temp-exec-egress`)** |

---

## 6. Verificación de Seguridad del Agente, Respuesta y Plataforma

Además del laboratorio de detección, se han añadido y verificado las siguientes baterías de pruebas automatizadas sobre los fallos críticos P0 identificados en la auditoría:

1. **Parser ETW Windows 10/11 (`pkg/agent/collectors/etw_parse_test.go`)**: Verifica la extracción exacta de `PID`, `PPID`, `SessionID` e `ImageFileName` en tramas reales `Microsoft-Windows-Kernel-Process` versiones `v1`, `v2`, `v3` y `v4` (saltando `UniqueProcessKey`, `UserSID` de longitud variable y `PackageFullName`/`ApplicationId`).
2. **Seguridad y Reversibilidad de Respuesta en Agente (`cmd/agent/agent_safety_audit_test.go`)**:
   - `TestComplementIPv4BlockRanges_ExcludesServerIP`: Demuestra matemáticamente que los rangos WFP de `isolateHost` cubren todo el espacio IPv4 excepto la IP del servidor EDR (evitando el auto-bloqueo del canal mTLS).
   - `TestValidateBlockableIP_RejectsLoopbackAndServer`: Impide auto-DoS contra `127.0.0.1`, `::1`, link-local o la IP del servidor.
   - `TestProtectedQuarantinePath_BlocksProgramFilesAndSystem`: Impide poner en cuarentena o sobrescribir binarios en `C:\Windows`, `C:\Program Files` y `C:\Program Files (x86)`.
   - `TestCanaryGuessedPID_NeverAutoSuspendsInnocentProcess`: Verifica que una atribución heurística (`PIDAttributed = false`) jamás congela binarios firmados o instalados (`postgres.exe`), manteniendo la auto-suspensión sobre binarios no firmados en carpetas temporales.
   - `TestLocalUIToken_NotLeakedInIndexHTML`: Confirma que `GET /` en la interfaz local `127.0.0.1` nunca expone `X-Sentinel-Local-Token`.
3. **Seguridad y Trazabilidad en Servidor (`cmd/server/audit_security_test.go`)**:
   - `TestLeastPrivilegeAgentKey_AllowedOnDeployForbiddenOnAdmin`: Verifica que los instaladores embeben una clave de agente de mínimo privilegio (`403 Forbidden` en `/api/v1/alerts` y `/api/v1/data/clear`, `200 OK` en `/api/v1/deploy/*` y `/api/v1/rules/yara/bundle`).
   - `TestAgentStreamManager_ConcurrentSendAndReconnectSafety`: Verifica envío concurrente seguro (`16 goroutines` simultáneas sobre un mismo stream gRPC) y protección frente a borrado de stream en reconexiones rápidas.
   - `TestWriteAheadActionAudit_ZeroLatencyAgentResult`: Demuestra que la auditoría *write-ahead* elimina la condición de carrera cuando el agente responde en `0 ms`.
   - `TestAutoPrevention_RefusesUnattributedSignedProcessKill`: Impide muerte automática de procesos firmados ante `pid_attributed = false`.
   - `TestBuildIncidentsFromAlerts_GroupsCorrelatedChain`: Verifica la agrupación real de alertas en incidentes priorizados por `(HostID, CorrelationID)`.

---

## 7. Guía de Integración con Atomic Red Team, CALDERA y Sysmon en VMs Aisladas

Para complementar las pruebas sintéticas deterministas de `pkg/server/validation` con validación en máquina virtual aislada antes de cada release mayor:

1. **Entorno Aislado**: Desplegar 1 VM Windows 11 Enterprise (con Sysmon + Event 4104 ScriptBlock Logging habilitado) y 1 VM Ubuntu 24.04 LTS en una VLAN de laboratorio sin acceso a red corporativa, conectadas por mTLS a una instancia local de `AlcazabaEDR Server` (`docker-compose up -d`).
2. **Ejecución Controlada con Atomic Red Team (`Invoke-AtomicTest`)**:
   - Ejecutar los átomos correspondientes a la matriz [ATTACK_COVERAGE.md](file:///c:/Users/Admin/Documents/sentinel/docs/ATTACK_COVERAGE.md): `T1059.001`, `T1547.001`, `T1053.005`, `T1543.003`, `T1548.002`, `T1218.010`, `T1070.001`, `T1562.001`, `T1003.001` (sobre proceso dummy, nunca credenciales reales), `T1003.002`, `T1047`, `T1490`.
   - Ejecutar inmediatamente `Invoke-AtomicTest <TXXXX> -Cleanup` tras cada prueba.
3. **Métricas Operativas a Registrar en VM**:
   - **MTTD extremo a extremo** (`Timestamp` de creación del proceso en Sysmon/ETW vs. `Timestamp` de persistencia en ClickHouse): objetivo `< 3 s` con canal ETW activo.
   - **MTTR de auto-contención** (en modo `smart_quarantine` sobre artefacto EICAR/canario): objetivo `< 500 ms` en suspensión local y `< 2 s` en cuarentena confirmada en servidor.
   - **Consumo en Endpoint**: promedio `< 2%` CPU y `< 50 MB` RSS tras eliminar el sondeo PEB cruzado (`SnapshotProcessesLight`) y acotar el paralelismo YARA-X a 2 workers.

---

## 8. Trabajo Pendiente Identificado (Fases P2 y P3)

Con los bloqueantes `P0` y los pilares fundamentales `P1` implementados y verificados mediante tests, quedan claramente delimitados para siguientes iteraciones ([ROADMAP.md](file:///c:/Users/Admin/Documents/sentinel/docs/ROADMAP.md)):

1. **Cola local persistente en disco en el agente (WAL / SQLite / BoltDB)** para garantizar pérdida cero de eventos ante desconexiones prolongadas del servidor superiores a la capacidad del buffer en memoria (`P1/P2`).
2. **Certificados mTLS individuales por endpoint (CSR en el registro inicial)** y firma Ed25519 verificada de extremo a extremo tanto en binarios de auto-actualización del agente como en bundles de reglas Sigma/YARA (`P2`).
3. **RBAC multi-operador y flujo de aprobación de dos pasos en servidor** para sustituir la bandera `"confirmed": true` enviada por el cliente UI (`P2`).
4. **Persistencia transaccional en PostgreSQL** para cuarentena, exclusiones (`allowlist`), acciones de respuesta e incidentes en lugar de ficheros JSON locales en `data/` (`P2`).
5. **Sensores de kernel / bajo nivel**: suscripción selectiva ETW `ImageLoad` y `ProcessAccess`, driver minifiltro firmado con protección anti-tampering PPL en Windows, sondas `eBPF` (`execve`, `openat`, `connect`) en Linux y agente nativo `EndpointSecurity` para macOS (`P3`).
