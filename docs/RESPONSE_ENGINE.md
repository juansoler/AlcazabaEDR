# Arquitectura de Respuesta, Contención e Incidentes

## 1. Visión: De Generador de Alertas a Plataforma de Contención Segura

El subsistema de respuesta de AlcazabaEDR está diseñado bajo cinco garantías de ingeniería:

1. **Supervivencia del canal de mando y control**: ninguna acción de aislamiento (`isolate`) ni de bloqueo de red (`block`, `block_domain`) puede cortar jamás la comunicación gRPC del agente con el servidor Sentinel.
2. **Protección frente a autodestrucción del sistema operativo**: listas estrictas de binarios y rutas críticas del SO en Windows y Linux impiden terminar o poner en cuarentena componentes vitales (`System32`, `/usr/bin`, motores críticos), tanto en modo automático como manual.
3. **Prohibición de contención destructiva sobre identidad no verificada**: ninguna acción automática suspende ni termina un proceso cuyo `PID` no esté atribuido de forma determinista (eliminando la suspensión por adivinación sobre `writers[0]`).
4. **Auditoría previa al despacho (`Write-Ahead Audit`)**: toda orden enviada a un endpoint se registra primero en el historial auditable antes de transmitirse por gRPC, evitando condiciones de carrera con `ReportActionResult`.
5. **Reversibilidad controlada**: toda medida de contención temporal dispone de su operación inversa documentada (`suspend` <-> `resume`, `quarantine` <-> `restore_quarantine`, `isolate` <-> `unisolate`, `block` <-> `unblock`, `block_domain` <-> `unblock_domain`).

---

## 2. Catálogo de Acciones de Respuesta y Reversibilidad

| Acción | Ámbito | Implementación Windows | Implementación Linux | Operación Inversa | Salvaguardas Activas |
|---|---|---|---|---|---|
| `suspend` | Árbol PID | `NtSuspendProcess` sobre árbol | `SIGSTOP` sobre árbol | `resume` (`NtResumeProcess` / `SIGCONT`) | Verifica `CreateTime <= NotAfter` (anti-PID-reuse) y lista de procesos protegidos |
| `terminate` / `kill` | Árbol PID | Congelación previa + `TerminateProcess` hijos->padre (+ cuarentena opcional de imagen) | `SIGSTOP` + `SIGKILL` hijos->padre (+ cuarentena opcional) | Restauración de imagen si hubo cuarentena | Bloquea PID reciclado (`NotAfter`), protege procesos del SO y `sentinel-agent` |
| `quarantine` | Fichero | Movimiento a `ProgramData\Sentinel\quarantine` + manifiesto SHA-256 | Movimiento a `/var/lib/sentinel/quarantine` + `chmod 0000` + manifiesto SHA-256 | `restore_quarantine` (verificando hash SHA-256) | Bloquea `C:\Windows`, `Program Files`, `/bin`, `/sbin`, `/usr`, `/lib`, `/etc`, `/boot` y directorio del agente; `restore` impide escritura arbitraria en directorios del SO |
| `isolate` | Host | Reglas `netsh advfirewall` sobre **rangos IP complementarios** que excluyen exactamente la IP del servidor Sentinel | Tabla `nftables` `inet sentinel_isolate` (`nft -f -` vía stdin) con cadenas `input`+`output`, soporte IPv4/IPv6, servidor permitido y renovación DHCP (`udp/67-68`) | `unisolate` (elimina reglas/tabla de aislamiento) | Nunca usa `action=block remoteip=any` en Windows WFP para no invalidar el `allow` hacia el servidor |
| `block` | IP remota | `netsh advfirewall` entrada/salida | `nftables` `inet sentinel_block` / `iptables` | `unblock` (elimina regla IP de firewall) | Rechaza loopback (`127.0.0.0/8`, `::1`), enlaces locales, redes de infraestructura inválida y la **propia IP del servidor Sentinel** |
| `block_domain` / `block_url` | Dominio / URL | Sinkhole en `hosts` + entradas con prefijo propio en políticas de navegador | Sinkhole en `/etc/hosts` + políticas JSON de navegador | `unblock_domain` / `unblock_url` | Protege dominios compartidos/infraestructura, **no bloquea IPs compartidas de CDN en firewall** y no borra GPOs corporativas preexistentes |
| `allow` | Exclusión | Registro local en agente + `AllowlistEntry` acotada en servidor | Registro local en agente + `AllowlistEntry` acotada en servidor | `DELETE /api/v1/allowlist/:id` | Exige ámbito, justificación y respeta `expires_at` |

---

## 3. Autorización, Modos de Política Automática y Seguridad del Canal

### 3.1. Separación de Credenciales y Control de Acceso
- **`SENTINEL_API_KEY` (Rol Operador / Administrador)**: requerida para operaciones de gestión de flota, ejecución de acciones de respuesta, consulta/borrado de datos, modificación de políticas y gestión de exclusiones.
- **`SENTINEL_AGENT_KEY` (Rol Agente / Despliegue de Mínimos Privilegios)**: token restringido inyectado en los scripts de instalación de endpoints (`deploy_api.go`), autorizado únicamente para rutas de descarga de binarios, checksums y sincronización de bundles de reglas. Un usuario local que extraiga la clave del endpoint recibe `403 Forbidden` ante cualquier intento de ejecutar trabajos RMM, acciones sobre otros hosts o manipulación de alertas.
- **Integridad del Stream gRPC**:
  - Cada stream registrado en `AgentStreamManager` dispone de un **mutex de escritura dedicado** (`sync.Mutex`), garantizando exclusión mutua estricta en llamadas concurrentes a `stream.Send(action)`.
  - Una vez vinculado el `host_id` inicial del stream (validado frente al certificado cliente cuando se emiten CNs por host), el servidor **rechaza cualquier evento posterior en ese stream cuyo `event.HostId` difiera del `host_id` autenticado**, impidiendo la inyección cruzada de telemetría.

### 3.2. Niveles Graduados de Respuesta Automática (`PreventionController`)
Las acciones automáticas se priorizan estrictamente según certeza de la evidencia e impacto operativo:

1. **`detect_only`**: genera alertas enriquecidas con JEV e incidentes correlacionados; todas las acciones de contención requieren confirmación explícita (`"confirmed": true`) del analista.
2. **`smart_quarantine` (Recomendado en producción)**:
   - Bloquea dominios/URLs maliciosos verificados (`score >= 70`, excluyendo dominios de alojamiento compartido).
   - Pone en cuarentena adjuntos de correo maliciosos (`score >= 70`) y artefactos con certeza determinista (coincidencia YARA o hash IOC confirmado en ThreatFox/VirusTotal/MalwareBazaar) fuera de rutas protegidas del SO.
   - Ante anomalías conductuales de ransomware (`score >= 85`), **solo actúa sobre procesos cuando el `PID` está atribuido de forma verificada** (`PID > 0` y atribución directa, nunca `writers[0]` adivinado).
3. **`strict_containment`**: añade suspensión/terminación automática sobre alertas críticas verificadas en ejecutables no protegidos y aislamiento de red seguro del endpoint ante impacto activo confirmado.

---

## 4. Gestión de Incidentes Correlacionados (`GET /api/v1/incidents`)

AlcazabaEDR agrupa las alertas individuales relacionadas en **Incidentes Operativos** (`Incident`) utilizando el `CorrelationID` de árbol de procesos y la proximidad temporal por host:

- **Agregación multi-alerta**: unifica en una sola entidad la cadena completa (p. ej. `WINWORD.EXE -> powershell.exe` + `conexión C2 saliente`, o `vssadmin delete shadows` + `entropy_burst`).
- **Campos del Incidente**:
  - `incident_id`, `host_id`, `correlation_id`, `status` (`open`, `mitigated`, `resolved`).
  - `severity` máxima y `risk_score` compuesto de la cadena.
  - `first_seen`, `last_seen`, `alert_count` y `timeline` ordenada cronológicamente de alertas y evidencias.
  - `mitre_tactics` y `mitre_techniques` consolidadas a lo largo del kill-chain.
  - `summary` y `recommended_actions` derivados del modelo JEV para guiar la contención y erradicación.
