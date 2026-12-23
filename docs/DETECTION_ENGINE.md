# Arquitectura y Funcionamiento del Motor de Detección de AlcazabaEDR

## 1. Principios de Diseño

El motor de detección reconstruido de AlcazabaEDR abandona el paradigma de evaluación estática de eventos aislados para operar como un **motor multicapa basado en evidencias independientes, contexto de linaje de procesos y confianza calibrada**:

1. **Un único camino canónico de ingesta (`pkg/server/ingest`)**: todo evento —llegue por `Stream` gRPC bidireccional, `SendEvents` unidireccional o `POST /api/v1/events`— atraviesa exactamente la misma canalización de validación, normalización, grafo de procesos, motores de detección, exclusiones acotadas y enriquecimiento JEV.
2. **Separación entre telemetría, señal débil y alerta**: toda la telemetría se persiste en ClickHouse, pero las señales débiles (`informational`/`low` o puntuación `< 50`) se acumulan como contexto de comportamiento en lugar de inundar al analista.
3. **Resistencia a evasión trivial**: la detección combina patrones de argumentos independientes del nombre del ejecutable (banderas abreviadas `/e`, `-ma <pid>`, invocaciones DLL), ubicación de ejecución (`Temp`, `Users\Public`, `/tmp`, `/dev/shm`), anomalías de linaje padre-hijo y correlación temporal proceso-fichero-red.
4. **Explicabilidad determinista (JEV)**: ninguna alerta es una caja negra; cada alerta expone hechos observados, técnica MITRE ATT&CK, nivel de confianza calibrado, impacto potencial y acciones recomendadas.

---

## 2. Flujo Extremo a Extremo del Pipeline

```mermaid
flowchart TD
    A["Evento Agente (gRPC / HTTP)"] --> B["Normalizer (pkg/server/ingest)"]
    B --> C["ProcessTree & Correlator (PPID -> PID, CorrelationID estable)"]
    C --> D["Multi-Evidence Behavioral Scorer (0..100 + Factores)"]
    C --> E["MasterEngine: Sigma (precompilado + schema-aware) + IOC + YARA + FIM + Registry + URL/Email"]
    C --> F["SequenceCorrelator (cadenas proceso-fichero-red vinculadas por linaje)"]
    C --> G["UEBAEngine (EWMA horario + linaje con corroboración)"]
    D --> H["Fusión de Evidencias, Filtro de Señales Débiles y Exclusiones Acotadas"]
    E --> H
    F --> H
    G --> H
    H --> I["Constructor JEV (Justificación, Evidencia, Veredicto y Confianza)"]
    I --> J["AlertService (Deduplicación + Persistencia ClickHouse + WebSocket + Agrupación en Incidente)"]
    B --> K["EventWriter (ClickHouse telemetría bruta)"]
```

---

## 3. Capas de Detección

### 3.1. Motor Sigma Precompilado y Consciente del Esquema (`pkg/server/detection`)
- **Precompilación de selectores y comodines**: las expresiones comodín (`*`, `?`) y expresiones regulares (`|re`) se compilan y cachean una sola vez en memoria en lugar de invocar `regexp.Compile` en cada comparación por evento, reduciendo órdenes de magnitud la asignación en heap y multiplicando el throughput.
- **Aislamiento estricto de fuentes de log**:
  - `process_creation` evalúa únicamente creaciones reales de proceso (excluyendo contenedores sintéticos `powershell_scriptblock`).
  - `ps_script` evalúa bloques de código PowerShell 4104 (`ScriptBlockText`).
  - `dns_query` evalúa consultas DNS (`Protocol == "dns"`), mientras `network_connection` evalúa flujos IP/puerto reales.
  - `file_event` y `registry_event` aíslan eventos de fichero frente a sobres sintéticos (`reg:`, `beh:`, `fim:`, `yara:`, `url:`, `mail:`).
- **Semántica segura ante campos no recolectados**:
  - `Field: null` solo evalúa `true` si el esquema del tipo de evento soporta dicho campo y su valor llegó vacío.
  - Los filtros negativos (`not filter_*`) que fallan exclusivamente por consultar campos ausentes en la telemetría del agente (`ParentCommandLine`, `DestinationHostname`, `Initiated`, `OriginalFileName`) no invierten la ausencia de telemetría en una alerta falsa.
- **Reglas Builtin Conductuales (`sigma_builtin.go`)**: reglas diseñadas específicamente sobre los campos reales del agente, sin keywords libres ambiguos y con cobertura de ejecución ofuscada (incluyendo ejecutables renombrados y banderas `/` o `-`), persistencia en Registro/Tareas/Servicios/SSH, escalado UAC/SUID, volcado de credenciales (`LSASS`, colmenas `SAM`/`SYSTEM`, `/etc/shadow`), movimiento lateral WMI/SMB y destrucción de copias de sombra.

### 3.2. Grafo de Árbol de Procesos y Correlación Multi-Evento (`pkg/server/pipeline`)
- **`ProcessTree` por host**: mantiene en memoria acotada los nodos activos `(HostID, PID)` con su `PPID`, ruta de imagen, línea de comandos, hash SHA-256, usuario, instante de observación y `CorrelationID` heredado desde el proceso raíz del árbol.
- **Herencia de `CorrelationID`**:
  - Cuando un proceso `P1` lanza `P2` (`P2.PPID == P1.PID`), `P2` hereda el `CorrelationID` de `P1`.
  - Cuando `P2` (o cualquiera de sus hijos `P3`) abre una conexión de red o escribe un fichero con `PID == P2.PID`, dicho evento recibe automáticamente el mismo `CorrelationID`, permitiendo reconstruir todo el incidente de extremo a extremo.
- **Cadenas Secuenciales (`SequenceCorrelator`)**:
  1. `seq-office-shell-net`: documento Office/PDF lanza intérprete de comandos y **ese mismo PID o un descendiente suyo** abre conexión hacia una IP pública externa en `<= 60s` (excluyendo mensajería nativa de navegador hacia binarios instalados en `Program Files`).
  2. `seq-dropper-exec`: fichero ejecutable depositado en disco y ejecutado en `<= 120s`.
  3. `seq-discovery-exfil`: proceso de reconocimiento/acceso a credenciales cuyo **propio árbol de ejecución** establece conexión saliente externa en `<= 90s`.
  4. `seq-recon-burst`: ejecución rápida de `>= 3` utilidades distintas de descubrimiento (`whoami`, `nltest`, `net`, `dsquery`, `ipconfig`, `id`, `uname`) dentro del mismo árbol de procesos en `<= 60s`.
  5. `seq-temp-exec-egress`: binario desconocido ejecutado desde directorio escribible por el usuario (`Temp`, `Users\Public`, `/tmp`, `/dev/shm`) que abre canal de red hacia una IP pública externa en `<= 60s` (cubre implantes C2 y herramientas de exfiltración personalizadas en `443`/`8443`).
  6. `seq-ransomware-precursor`: inhibición de copias de seguridad/recuperación (`vssadmin`, `wbadmin`, `bcdedit`, parada de servicios de BD/backup) combinada con anomalía de cifrado/canario en `<= 5m`.

### 3.3. Motor de Puntuación Multi-Evidencia (`DefaultScorer`)
La puntuación heurística combina factores aditivos independientes y atenuadores contextuales explicables:

| Factor | Puntos | Justificación Conductual | MITRE ATT&CK |
|---|---:|---|---|
| `system_binary_outside_system_dir` | `+55` | Nombre de binario crítico del SO ejecutado fuera de su ruta canónica | `T1036.005` |
| `lookalike_system_binary_name` | `+50` | Typosquatting/homógrafo de binario del SO (`svch0st.exe`, `expl0rer.exe`) | `T1036.005` |
| `encoded_or_hidden_script_execution` | `+55` | Ejecución oculta (`-w hidden`, `/windowstyle hidden`) combinada con carga codificada (`-enc`, `/e`, `FromBase64String`+`IEX`), incluso en binario renombrado | `T1059.001`, `T1027` |
| `server_or_service_spawns_shell` | `+55` | Proceso servidor (`w3wp.exe`, `sqlservr.exe`, `apache2`, `nginx`, `tomcat`) lanza shell o `services.exe` lanza binario en ruta de usuario | `T1505.003`, `T1569.002` |
| `credential_theft_behavior` | `+60` | Herramienta o patrón de argumentos de volcado de memoria/credenciales (`-ma <pid/lsass>`, `MiniDump`, `sekurlsa`, `reg save HKLM\SAM`, `/etc/shadow`) | `T1003` |
| `ssh_or_cron_persistence_tamper` | `+60` | Escritura por línea de comandos sobre `authorized_keys`, `/etc/cron*` o `/etc/ld.so.preload` | `T1098.004`, `T1053.003` |
| `office_to_script_interpreter` | `+40` | Aplicación ofimática/PDF inicia intérprete de scripting | `T1204.002`, `T1059` |
| `execution_from_user_writable_dir` | `+25` | Imagen ejecutada desde `Temp`, `Downloads`, `Users\Public`, `/tmp`, `/dev/shm` | `T1036` |
| `script_interpreter_network` | `+25` | Intérprete de scripting abre socket de red | `T1071` |
| `user_writable_binary_external_net` | `+55` | Proceso ejecutado desde ruta temporal/pública establece conexión TCP hacia IP pública externa | `T1071.001`, `T1041` |
| `commonly_abused_port` | `+15` | Puerto externo asociado frecuentemente a frameworks C2 (`4444`, `1337`, etc.) | `T1071` |
| `weak_sigma_corroboration` | `+20` | Señal Sigma `low`/`informational` presente en el mismo evento (solo alerta si suma `>= 50` con otro factor) | *(según regla)* |
| `private_destination` | `-10` | Destino RFC1918/interno en conexión de red | — |

---

## 4. Anatomía Explicable de Cada Detección (Modelo JEV)

Toda alerta publicada por `AlertService` incluye metadatos estructurados verificables:

- **Qué ha sucedido (`rule_title`, `description`)**: resumen técnico conciso del comportamiento observado.
- **Por qué resulta sospechoso (`jev.justification`)**: explicación causal basada en la regla, cadena secuencial o suma de factores independientes.
- **Qué evidencias lo respaldan (`jev.observed_facts`, `score_breakdown`)**: lista cerrada de hechos extraídos directamente del evento (`host_id`, `event_id`, `pid`, `ppid`, `image`, `parent_image`, `command_line`, `sha256`, `remote_ip:port`, `correlation_id` y factores con peso real).
- **Técnica MITRE ATT&CK (`mitre_techniques`, `tags`)**: identificadores canónicos enriquecidos (`T1059.001 - PowerShell`, tácticas normalizadas).
- **Clasificación y nivel de confianza (`jev.classification`, `jev.confidence`)**: clasificación `suspicious` o `malicious` y confianza calibrada (`low`, `medium`, `high`) derivada del número e independencia de las fuentes de evidencia (nunca una probabilidad estadística ficticia).
- **Impacto potencial (`jev.potential_impact`)**: riesgo operativo concreto (compromiso de credenciales de dominio, ejecución remota de código, cifrado destructivo, persistencia).
- **Acciones recomendadas (`recommended_actions`)**: pasos priorizados de verificación y contención segura adaptados al tipo de evidencia.
