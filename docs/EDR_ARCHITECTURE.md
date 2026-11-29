# Sentinel EDR - Arquitectura del Sistema

## Resumen Ejecutivo

Sentinel EDR es un sistema de detección y respuesta en endpoints de código abierto diseñado para proporcionar protección multicapa contra amenazas cibernéticas avanzadas. El sistema evalúa eventos de proceso y red de los agentes con reglas Sigma (motor interno), los puntúa mediante un pipeline de scoring heurístico y los correlaciona antes de generar alertas. La respuesta se entrega a los agentes a través de un stream bidireccional con mTLS.

## Tabla de Contenidos

1. [Arquitectura General](#arquitectura-general)
2. [Componentes del Sistema](#componentes-del-sistema)
3. [Motor de Detección](#motor-de-detección)
4. [Sistema de Respuesta](#sistema-de-respuesta)
5. [Inteligencia de Amenazas](#inteligencia-de-amenazas)
6. [Modelo de Datos](#modelo-de-datos)
7. [API y Comunicación](#api-y-comunicación)
8. [Mapeo MITRE ATT&CK](#mapeo-mitre-attck)
9. [Despliegue](#despliegue)

---

## Arquitectura General

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           SENTINEL EDR SYSTEM                               │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌─────────────┐    gRPC/HTTP    ┌─────────────────┐                        │
│  │   AGENTE    │ ◄──────────────► │    SERVIDOR     │                        │
│  │  (Windows)  │    (mTLS)        │   (Central)     │                        │
│  └─────────────┘                  └────────┬────────┘                        │
│       │                                     │                                 │
│       │    Recoleccion de                   │                                 │
│       │    eventos                          │    ┌─────────────────┐          │
│       │                                     └───►│   ALMACENAMIENTO │          │
│       │                                         │   (ClickHouse)   │          │
│       │       ┌─────────────────────────────────┴─────────────────┘          │
│       │       │   CAPAS DE DETECCION                                        │
│       │       ├──────────────────────────────────────────────────────────┤   │
│       │       │  ┌──────────┐  ┌──────────┐  ┌──────────┐                │
│       │       │  │   SIGMA  │  │ SCORING  │  │ CORRELAC │
│       │       │  │   ENGINE │  │ + BASE  │  │ ION      │                │
│       │       │  └──────────┘  └──────────┘  └──────────┘                │
│       │       └──────────────────────────────────────────────────────────┘   │
│       │                                    │                                 │
│       │                                    ▼                                 │
│       │                        ┌─────────────────────┐                       │
│       │                        │  ALERTA             │                       │
│       │                        └─────────────────────┘                       │
│       │                                     │                                 │
│       │   ┌─────────────────────────────────────┴─────────────────────┐       │
│       │   ▼                                                                    │
│       │  ┌─────────────────────┐    acciones (dry-run / aprobación)         │
│       │  │   RESPONDER          │    ┌─────────────────────┐               │
│       │  │   (gRPC stream)     │───►│  AGENTE (local)     │               │
│       │  └─────────────────────┘    └─────────────────────┘               │
│       │                                                                      │
│  └──────────────────────────────────────────────────────────────────────────┘
```

---

## Componentes del Sistema

### 1. Agente (Endpoint)

El agente de Sentinel se ejecuta en cada endpoint protegido y es responsable de:

#### 1.1 Colección de Eventos

- **Process Collector**: crea de procesos con APIs nativas (Toolhelp/PEB/IP Helper
  en Windows, `/proc` en Linux), PID + creation time, línea de comandos, usuario
- **Parent resolution**: el padre se resuelve por PID con verificación de
  creación (un PID reciclado no se atribuye a un proceso distinto)
- **Hash**: SHA-256 del binario de la imagen (fichero estable por tamaño+mtime,
  caché acotada y sin servir digest de un fichero cambiado)
- **Network Collector**: conexiones de red, puertos, protocolos, direcciones

#### 1.2 Capacidades de Respuesta

- `terminate`: Terminar procesos maliciosos
- `quarantine`: Mover archivos a cuarentena
- `block`: Bloquear conexiones de red
- `allow`: Agregar a lista de permitidos
- `isolate`: Aísla el endpoint de la red

#### 1.3 Comunicación

- gRPC bidireccional con el servidor
- Streaming de eventos en tiempo real
- Recepción de acciones de respuesta
- mTLS para autenticación mutua; el agente no degrada TLS salvo opt-in

### 2. Servidor Central

El servidor central proporciona:

- **Ingesta de Eventos**: Recibe y procesa eventos de todos los agentes
- **Almacenamiento**: ClickHouse para eventos/alertas, PostgreSQL para el registry
- **Motor de Detección**: Evaluación Sigma + scoring heurístico
- **API REST**: Interfaz para UI y herramientas externas
- **WebSocket**: Notificaciones en tiempo real
- **Gestión de Respuestas**: Envío de acciones a agentes

---

## Motor de Detección

### Arquitectura

El motor de detección compone el engine de Sigma, el scoring heurístico y la
correlación en una sola evaluación por evento:

```
                    ┌─────────────────────┐
                    │    EVENTO ENTRANTE   │
                    └──────────┬──────────┘
                               │
               ┌───────────────┼───────────────┐
               ▼               ▼               ▼
        ┌─────────────┐  ┌─────────────┐  ┌─────────────┐
        │    SIGMA    │  │ SCORING +   │  │ CORRELACIÓN │
        │   ENGINE    │  │ BASELINE    │  └──────┬──────┘
        └──────┬──────┘  └──────┬──────┘           │
               │                │                 ▼
               └────────────────┘        ┌─────────────────┐
                                       │      ALERTA      │
                                       └─────────────────┘
```

### 1. Sigma Engine

Implementa el estándar Sigma (DRL 1.1) para detección basada en eventos:

- **Reglas de proceso**: Creación de procesos sospechosos
- **Reglas de red**: Conexiones anómalas
- **Ubicación**: `rules/sigma/`

El evaluador interno soporta condiciones con `and`/`or`/`not`, paréntesis,
cuantificadores (`1 of`, `all of`) y modificadores de campo (`|endswith`,
`|contains`, `|re`, ...). Los conditions se compilan una sola vez al cargar.
Los builtin del motor se cargan desde el directorio de reglas configurado
(`SIGMA_RULES_PATH`); las reglas desconocidas se reportan y no se evalúan.

### 2. Scoring y Correlación

- **Scoring**: heurístico desde los hechos del evento (binario fuera de
  directorio de sistema, tool de robo de credenciales, ejecución desde
  directorio escribible por el usuario, Office → script interpreter, puertos
  abusivos). Cada factor aporta puntos y explica su contribución.
- **Deduplicación**: ventana sobre la clave del evento.
- **Baseline**: desviación sobre los arribos de cada clave.
- **Correlación**: ventana de 5 min por host.

### 3. Inteligencia de Amenazas

Un worker asíncrono (`pkg/server/enrichment`) consulta la reputación de las
direcciones públicas que aparecen en eventos que **ya generaron una alerta**.
Está desactivado hasta que se configura alguna fuente (variables
`ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `ALIENVAULT_OTX_ENABLED`).

- La puntuación es la mayor confianza de abuso reportada por una fuente
  (0-100); se reduce a la mitad si una fuente identifica la dirección como
  servicio común o falso positivo conocido.
- El fallo de una fuente nunca se interpreta como "no maliciosa": el resultado
  registra qué fuentes respondieron y cuáles fallaron.
- Una dirección maliciosa genera una alerta (`threat-intel/ip-reputation`) por
  host y dirección, repetida como máximo una vez por hora.

### 4. Alertas

La alerta se genera (Sigma, heurística o threat intel) y se persiste antes de
hacer broadcast, con deduplicación por regla + host + evento y metadatos
acotados (máx. 4096 bytes).

### 5. Machine Learning

No implementado (el paquete `pkg/server/ml` fue eliminado).

---

## Sistema de Respuesta

### Acciones Disponibles

| Acción | Descripción | Nivel de Riesgo |
|--------|-------------|-----------------|
| `terminate` | Termina un proceso malicioso | Medio |
| `quarantine` | Mueve archivo a cuarentena seguro | Bajo |
| `block` | Bloquea IP/dominio en firewall | Bajo |
| `allow` | Agrega a lista de permitidos | Bajo |
| `isolate` | Aísla el endpoint de la red | Alto |

### Flujo de Respuesta

```
1. UI/API recibe alerta
        │
        ▼
2. Operador selecciona acción
        │
        ▼
3. Servidor verifica agente conectado
        │
        ▼
4. Acción enviada via gRPC stream
        │
        ▼
5. Agente ejecuta acción localmente
        │
        ▼
6. Resultado reportado al servidor
```

---

## Inteligencia de Amenazas

### Gestión de IoCs

El paquete `pkg/server/enrichment` consulta fuentes abiertas de reputación de
IPs desde un worker asíncrono, fuera del camino crítico de detección.

### Fuentes de Inteligencia

- **AbuseIPDB**: confianza de abuso y número de informes (requiere API key)
- **AlienVault OTX**: número de pulses y validación de falsos positivos
- **GreyNoise Community**: escáneres de Internet y servicios comunes (RIOT)

No hay soporte de feeds tipo MISP todavía.

---

## Modelo de Datos

### Evento de Proceso

```json
{
  "event_id": "proc_1234_1699999999",
  "host_id": "WORKSTATION-001",
  "event_type": "EVENT_TYPE_PROCESS",
  "timestamp": 1699999999,
  "process": {
    "pid": 1234,
    "name": "powershell.exe",
    "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "command_line": "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0A...",
    "parent_name": "winword.exe",
    "parent_path": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    "parent_pid": 5678,
    "user": "DOMAIN\\user",
    "session_id": 1,
    "hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f8a58f6f8d0a...
  }
}
```

### Alerta

```json
{
  "id": "alert_sigma_001_WORKSTATION-001_1699999999",
  "rule_id": "sigma-001",
  "rule_title": "Suspicious PowerShell Encoded Command",
  "severity": "high",
  "description": "Detected encoded PowerShell command execution",
  "host_id": "WORKSTATION-001",
  "event_id": "proc_1234_1699999999",
  "timestamp": 1699999999,
  "tags": ["attack.execution", "attack.t1059.001"],
  "status": "new"
}
```

---

## API y Comunicación

### Endpoints REST

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| GET | `/api/v1/events` | Lista de eventos |
| POST | `/api/v1/events` | Ingesta de evento (ruta única de procesamiento) |
| GET | `/api/v1/alerts` | Lista de alertas |
| GET | `/api/v1/agents` | Registry de agentes (PostgreSQL) + conectados (gRPC) |
| POST | `/api/v1/alerts/:id/action` | Ejecutar acción |
| GET | `/api/v1/quarantine` | Lista de cuarentena |
| GET | `/api/v1/allowlist` | Lista de permitidos |
| GET | `/api/v1/debug/streams` | Debug de streams |
| GET | `/api/v1/stats` | Estadísticas |
| GET | `/api/v1/pipeline/stats` | Estadísticas del pipeline |

### gRPC Services

```protobuf
service AgentService {
    rpc Register(AgentRegistration) returns (RegisterResponse);
    rpc Stream(stream Event) returns (stream Action);
    rpc SendHeartbeat(Heartbeat) returns (HeartbeatResponse);
}
```

---

## Mapeo MITRE ATT&CK

Las reglas Sigma mapean técnicas; el pipeline aporta scoring, no un mapeo por
heurística:

| ID | Técnica | Regla Sigma |
|----|---------|-------------|
| T1059.001 | PowerShell | sigma (encoded command) |
| T1055 | Process Injection | sigma |
| T1003.001 | LSASS Access | sigma (credential theft) |
| T1547.001 | Registry Run Keys | sigma |
| T1053 | Scheduled Task | sigma |
| T1021.002 | SMB Lateral Movement | sigma |
| T1071 | Application Layer Protocol | sigma |
| T1486 | Data Encrypted for Impact | sigma |
| T1566 | Phishing | sigma |
| T1218 | Signed Binary Proxy | sigma |

---

## Despliegue

### Requisitos

- **Servidor**: 2 CPU, 4GB RAM, 50GB SSD
- **ClickHouse**: 1GB RAM mínimo
- **PostgreSQL**: 1GB RAM mínimo (metadata store)
- **Agente**: Windows 7+, 50MB RAM

### Arquitectura de Despliegue

```
┌─────────────────────────────────────────────────────────────────┐
│                        DMZ/Externa                              │
│  ┌─────────────┐                                                 │
│  │  AGENTE 1   │──┐                                              │
│  │  (Workstation) │  │                                             │
│  └─────────────┘  │                                              │
│                   │                                              │
│  ┌─────────────┐  │    ┌─────────────┐    ┌─────────────────┐   │
│  │  AGENTE 2   │──┼───►│   FIREWALL  │───►│  SENTINEL       │   │
│  │  (Server)    │  │    │    (gRPC)   │    │  SERVER         │   │
│  └─────────────┘  │    └─────────────┘    │  - API REST     │   │
│                   │                        │  - gRPC         │   │
│  ┌─────────────┐  │                        │  - WebSocket    │   │
│  │  AGENTE N   │──┘                        │  - Detección    │   │
│  │  (Endpoint)  │                           └────────┬────────┘   │
│  └─────────────┘                                    │            │
│                                                     ▼            │
│                                            ┌─────────────────┐   │
│                                            │   CLICKHOUSE    │   │
│                                            │   (Event Store) │   │
│                                            └─────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

---

## Actualización de Reglas

### Proceso de Actualización

1. **Detección de nueva amenaza**
2. **Análisis y creación de regla**
3. **Pruebas en entorno de laboratorio**
4. **Despliegue a producción**
5. **Feedback y refinamiento**

### Fuentes de Reglas

- **SigmaHQ**: https://github.com/SigmaHQ/sigma
- **Yara-Rules**: https://github.com/Yara-Rules/rules
- **MISP**: Feed de inteligencia de amenazas

---

## Conclusiones

Sentinel EDR proporciona una arquitectura para:

1. **Detección**: Sigma, scoring heurístico, correlación
2. **Respuesta en tiempo real**: Acciones automatizadas en endpoints
3. **Escalabilidad**: Arquitectura distribuida con ClickHouse
4. **Extensibilidad**: Framework modular para nuevas detecciones
5. **Cumplimiento**: Mapeo completo a MITRE ATT&CK

El sistema está diseñado para ser desplegado en entornos de producción mientras mantiene un bajo impacto en el rendimiento de los endpoints protegidos.
