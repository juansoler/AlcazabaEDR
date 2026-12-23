# Análisis y Tratamiento Estructural de Falsos Positivos en AlcazabaEDR

## 1. Por Qué AlcazabaEDR Generaba un 70% de Falsos Positivos

En la evaluación empírica de línea base (`pkg/server/validation`), **14 de los 20 escenarios empresariales legítimos dispararon 23 alertas** (`FPR = 70,00%`, `Precision = 66,67%`). El análisis de causa raíz demuestra que los falsos positivos no provenían de un único fallo, sino de **seis defectos estructurales acumulativos**:

1. **Coincidencia por subcadenas libres (`matchKeyword`) sobre todo el evento (`pkg/server/detection/sigma_builtin.go`)**:
   - `edr-007` (*Credential Dumping*, `critical`) buscaba `*lsass*` y `*dumping*` sin anclar campo. Cualquier proceso hijo legítimo de `lsass.exe` (`efsui.exe`), cualquier instancia de Chrome/Edge con `--enable-crash-dumping` o cualquier copia de seguridad `pg_dump` con `"dumping"` en la ruta generaba una alerta **crítica**.
   - `edr-001` (*Suspicious Process Creation*, `high`) disparaba ante cualquier `-nop` o `bypass`, penalizando terminales de VS Code, gestores de paquetes y scripts administrativos firmados.
   - `edr-008` (*WMIExec*, `high`) evaluaba únicamente `Condition: "wmi_process"`, ignorando su propio selector `lateral_movement_args` y alertando en toda consulta local de inventario WMI.
   - `edr-014` (*Explorer Child*, `medium`) trataba abrir `cmd.exe`, `powershell.exe` o `rundll32.exe` desde el escritorio de Windows como amenaza.
   - `edr-018` (*ScriptBlock AMSI/Obfuscation*, `critical`) alertaba ante `FromBase64String` aislado sin indicadores de reflexión, inyección ni manipulación de AMSI.

2. **Inversión errónea de filtros negativos (`and not filter_*`) por telemetría ausente (`pkg/server/detection/sigma_match.go:217-235`)**:
   - 42 reglas de SigmaHQ dependen de campos no recolectados por el agente (`ParentCommandLine`, `DestinationHostname`, `Initiated`, `OriginalFileName`, `Provider_Name`) dentro de selectores `filter_*`. Al devolver `false` por ausencia del campo, la negación `not filter_*` se convertía siempre en `true` (p. ej. `conhost.exe` bajo `svchost.exe` en `BEN-15`).
   - 8 reglas adicionales verificaban `Campo: null` sobre campos nunca recolectados (`CurrentDirectory`, `OriginalFileName`, `Company`), coincidiendo en el 100% de los eventos.

3. **Contaminación cruzada de tipos de evento (`pkg/server/detection/sigma.go:516-520`)**:
   - Los bloques de código PowerShell 4104 (`Name = "powershell_scriptblock"`) viajaban como `EVENT_TYPE_PROCESS` y eran evaluados también contra las 1.341 reglas de `process_creation`.

4. **Promoción directa de reglas Sigma `informational` y `low` a alertas operativas**:
   - Reglas SigmaHQ de nivel `low`/`informational` concebidas como señales de inventario o correlación (ejecución no interactiva de PowerShell `f4bbd493`, ejecución simple de `whoami.exe` `502b42de` o `nltest.exe` `903076ff`) inundaban la bandeja de alertas con la misma visibilidad que un incidente real.

5. **Correlación secuencial y UEBA sin contexto de árbol de procesos ni madurez (`sequence.go`, `ueba.go`)**:
   - `SequenceCorrelator` cruzaba procesos de reconocimiento o shells de navegador con conexiones HTTPS externas realizadas por **otros procesos distintos** en el mismo equipo (`BEN-10`, `BEN-11`).
   - `UEBAEngine` abandonaba su fase de aprendizaje tras solo 50 procesos y emitía alertas `high` cuando aplicaciones complejas como Outlook lanzaban componentes legítimos firmados en `Program Files` (`msedgewebview2.exe`, `BEN-13`).

6. **Exclusiones inoperantes en el motor de detección (`pkg/server/response/response.go`)**:
   - Las entradas añadidas a `allowlist.json` no se aplicaban a las alertas de Sigma, Heurística, Secuencias ni UEBA (`BEN-20`), e incluso descartaban silenciosamente ámbitos adicionales sobre un mismo indicador.

---

## 2. Taxonomía Operativa de Cuatro Niveles

Para impedir que toda desviación menor se convierta en ruido para el SOC, AlcazabaEDR diferencia explícitamente cuatro niveles de actividad en cada evaluación:

| Clasificación | Rango de Riesgo | Significado Técnico | Tratamiento en el Sistema |
|---|---|---|---|
| **`legitimate`** | `0 – 24` | Actividad ordinaria del sistema operativo, aplicaciones corporativas en rutas estándar o actividad cubierta por una exclusión acotada vigente. | Se almacena como telemetría histórica en ClickHouse para hunting; **0 alertas**. |
| **`anomalous`** | `25 – 49` | Señal aislada de bajo contexto (p. ej. `whoami.exe` individual, PowerShell no interactivo sin carga sospechosa, coincidencia Sigma `low`/`informational` única). | Se registra en telemetría enriquecida, alimenta el grafo del árbol de procesos y suma contexto al correlador; **no genera alerta individual**. |
| **`suspicious`** | `50 – 79` | Comportamiento anómalo corroborado por múltiples factores independientes (linaje inusual, ejecución desde directorio escribible + red externa, persistencia no estándar). | Genera **alerta `medium` o `high`** con desglose JEV completo para triaje; sin acciones destructivas automáticas. |
| **`malicious`** | `80 – 100` | Evidencia de alta certeza o cadena multi-etapa confirmada (volcado de credenciales, manipulación AMSI/Defender, ráfaga de cifrado, ejecución proxy remota, IOC/YARA verificado). | Genera **alerta `high` o `critical`** con evidencia verificable, agrupación en incidente y elegibilidad para contención controlada según política. |

---

## 3. Arquitectura de Reducción de Falsos Positivos sin Ceguera

### 3.1. Evaluación Sigma Consciente del Esquema de Telemetría
- **Separación estricta de `logsource`**: `process_creation` excluye eventos sintéticos `powershell_scriptblock`; las reglas sin categoría que requieren `EventID` numérico de Windows EventLog no se evalúan contra UUIDs de eventos del agente.
- **Protección frente a telemetría desconocida**: el motor distingue entre *campo recolectado pero vacío* y *campo no soportado por el esquema del evento*.
  - `Field: null` sobre un campo no soportado devuelve `false` (no podemos afirmar que un binario carezca de `Company` u `OriginalFileName` en su cabecera PE si el protocolo no transporta ese campo).
  - Si un selector negativo (`not filter_*`) falla **únicamente** porque referencia campos no soportados por la telemetría del evento, el filtro se marca como *indeterminado por falta de telemetría* y no invierte `not indeterminate` en una alerta falsa.
- **Conversión de reglas `low`/`informational` en señales de contexto**: las coincidencias Sigma de nivel `informational` o `low` no publican alertas autónomas; se inyectan como factores observables en el proceso/árbol para elevar la puntuación solo cuando concurren con otras evidencias.

### 3.2. Contextualización Conductual de Proceso, Ruta y Linaje
- **Intérpretes y herramientas de administración**: PowerShell con `-ExecutionPolicy Bypass -File <ruta>` lanzado desde aplicaciones instaladas en `Program Files` (`Code.exe`, agentes de gestión) sin cradles de red, sin `-EncodedCommand`, sin ventana oculta (`-w hidden`) y sin padres de alto riesgo (`winword.exe`, `w3wp.exe`, `wmiprvse.exe`) se clasifica como `legitimate`/`anomalous`, mientras que `-enc`, `DownloadString`, `IEX` o padres de servidor/documento escalan a `suspicious`/`malicious`.
- **Vínculo estricto de árbol de procesos en secuencias**: una conexión de red solo completa una cadena `Office -> Shell -> Red` o `Recon/Staging -> Exfiltración` cuando el `PID` del socket coincide con el proceso sospechoso o con uno de sus descendientes en el grafo `ProcessTree` del host (o comparte el ejecutable recién depositado).
- **Madurez UEBA con corroboración**: las transiciones `padre -> hijo` no vistas previamente desde padres sensibles (`OUTLOOK.EXE`, `WINWORD.EXE`, motores de BD) solo generan alerta cuando el binario hijo **no** reside en rutas de programas del sistema de confianza o presenta argumentos/ubicación sospechosos.

### 3.3. Sistema de Exclusiones Acotadas, Justificadas y Auditables

> **Regla de diseño innegociable**: Queda prohibido resolver falsos positivos desactivando reglas globalmente o creando listas blancas abiertas sobre nombres genéricos como `powershell.exe` o dominios de nube compartidos (`s3.amazonaws.com`).

Toda exclusión gestionada por `ResponseManager` (`pkg/server/response/response.go`) e integrada en `ingest.Service` cumple cinco controles:

1. **Ámbito mínimo obligatorio (`HasScope`)**: combina el indicador o `RuleID` con condiciones verificables:
   - `rule_id` (acota la excepción a una regla específica sin cegar el resto de motores).
   - `host_id` (acota a un servidor o grupo concreto).
   - `sha256` y/o `process_path` y/o `process_name`.
   - `command_line` / `url_prefix` / `access_key` / `user`.
2. **Justificación y autoría obligatorias**: cada entrada registra `description` (ticket/cambio justificado), `added_by` y `added_at`.
3. **Caducidad temporal (`expires_at`)**: las excepciones operativas admiten TTL automático; una vez vencido `expires_at`, dejan de aplicar inmediatamente en todos los motores sin requerir reinicio.
4. **Coexistencia de múltiples ámbitos y caché en memoria thread-safe**: múltiples exclusiones acotadas para un mismo binario o dominio (p. ej. `rclone` en `SRV-BACKUP-01` y `aws.exe` en `SRV-CI-02`) coexisten sin sobrescribirse y se evalúan en memoria bajo `sync.RWMutex` en microsegundos (`0` lecturas de disco en el camino crítico).
5. **Trazabilidad de supresión**: un evento cubierto por una exclusión **nunca se descarta de ClickHouse** (la telemetría forense permanece intacta) y su supresión incrementa el contador auditado `Stats().Suppressed` junto con la referencia a `entry_id`.
