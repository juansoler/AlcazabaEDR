# Sentinel EDR - Arquitectura del Sistema

## Resumen Ejecutivo

Sentinel EDR es un sistema de detección y respuesta en endpoints de código abierto diseñado para proporcionar protección multicapa contra amenazas cibernéticas avanzadas. El sistema integra múltiples técnicas de detección incluyendo firmas (YARA, Sigma), análisis heurístico, machine learning ligero e inteligencia de amenazas para identificar y responder a ataques en tiempo real.

## Tabla de Contenidos

1. [Arquitectura General](#arquitectura-general)
2. [Componentes del Sistema](#componentes-del-sistema)
3. [Motor de Detección](#motor-de-detección)
4. [Sistema de Respuesta](#sistema-de-respuesta)
5. [Machine Learning](#machine-learning)
6. [Inteligencia de Amenazas](#inteligencia-de-amenazas)
7. [Modelo de Datos](#modelo-de-datos)
8. [API y Comunicación](#api-y-comunicación)
9. [Mapeo MITRE ATT&CK](#mapeo-mitre-attck)
10. [Despliegue](#despliegue)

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
│       ▼                                         └─────────────────┘          │
│  ┌─────────────────────────────────────────────────────────────────────┐     │
│  │                    CAPAS DE DETECCION                                │     │
│  ├─────────────────────────────────────────────────────────────────────┤     │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐             │     │
│  │  │   YARA   │  │  Sigma   │  │ Heuristic│  │ ML Light │             │     │
│  │  │  Rules   │  │  Rules   │  │ Engine   │  │ Classifier│            │     │
│  │  └──────────┘  └──────────┘  └──────────┘  └──────────┘             │     │
│  └─────────────────────────────────────────────────────────────────────┘     │
│                                    │                                          │
│                                    ▼                                          │
│                        ┌─────────────────────┐                               │
│                        │  THREAT INTELLIGENCE │                              │
│                        │  (IoC Checking)      │                               │
│                        └─────────────────────┘                               │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Componentes del Sistema

### 1. Agente (Endpoint)

El agente de Sentinel se ejecuta en cada endpoint protegido y es responsable de:

#### 1.1 Colección de Eventos

- **Process Collector**: Monitorea creación de procesos, propiedades, línea de comandos, usuario
- **Network Collector**: Rastrea conexiones de red, puertos, protocolos, direcciones
- **Resource Collector**: Supervisa uso de CPU, memoria, handles, threads
- **Hash Collector**: Calcula hashes SHA256/MD5 de archivos ejecutados

#### 1.2 Capacidades de Respuesta

- `terminate`: Terminar procesos maliciosos
- `quarantine`: Mover archivos a cuarentena
- `block`: Bloquear conexiones de red
- `allow`: Agregar a lista de permitidos

#### 1.3 Comunicación

- gRPC bidireccional con el servidor
- Streaming de eventos en tiempo real
- Recepción de acciones de respuesta
- mTLS para autenticación mutua

### 2. Servidor Central

El servidor central proporciona:

- **Ingesta de Eventos**: Recibe y procesa eventos de todos los agentes
- **Almacenamiento**: Persistencia en ClickHouse para análisis
- **Motor de Detección**: Evaluación multi-engine de eventos
- **API REST**: Interfaz para UI y herramientas externas
- **WebSocket**: Notificaciones en tiempo real
- **Gestión de Respuestas**: Envío de acciones a agentes

---

## Motor de Detección

### Arquitectura Multi-Engine

El motor de detección integra cuatro engines complementarios:

```
                    ┌─────────────────────┐
                    │    EVENTO ENTRANTE   │
                    └──────────┬──────────┘
                               │
              ┌────────────────┼────────────────┐
              ▼                ▼                ▼
       ┌─────────────┐  ┌─────────────┐  ┌─────────────┐
       │    YARA     │  │    SIGMA    │  │  HEURISTIC  │
       │   ENGINE    │  │   ENGINE    │  │   ENGINE    │
       └──────┬──────┘  └──────┬──────┘  └──────┬──────┘
              │                │                │
              └────────────────┼────────────────┘
                               ▼
                    ┌─────────────────────┐
                    │   FUSION & SCORING  │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │      ALERTA         │
                    └─────────────────────┘
```

### 1. YARA Engine

Utiliza reglas YARA para detección basada en firmas:

- **Reglas de malware**: Identifica familias de malware conocidas
- **Reglas de comportamiento**: Detecta patrones de código malicioso
- **Reglas de packers**: Identifica empaquetadores sospechosos

Ubicación: `rules/windows/`, `rules/linux/`

### 2. Sigma Engine

Implementa el estándar Sigma para detección basada en eventos:

- **Reglas de proceso**: Creación de procesos sospechosos
- **Reglas de red**: Conexiones anómalas
- **Reglas de archivo**: Actividad de archivo sospechosa
- **Reglas de persistencia**: Modificaciones de autorun

Ubicación: `rules/sigma/`

### 3. Heuristic Engine

Detección basada en comportamiento sin firmas:

- **Office spawning shells**: Word/Excel lanzando cmd.exe
- **Encoded PowerShell**: Comandos codificados en PowerShell
- **Suspicious ports**: Conexiones a puertos conocidos de malware
- **Privilege escalation**: Patrones de escalada de privilegios
- **Lateral movement**: Patrones de movimiento lateral
- **Data exfiltration**: Patrones de exfiltración de datos

### 4. ML Classifier

Clasificación usando machine learning ligero:

- **Static Features**: Extracción de características PE
- **Behavioral Features**: Patrones de comportamiento
- **Anomaly Detection**: Detección de desviaciones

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

## Machine Learning

### Clasificador de Malware Estático

Extrae características de archivos PE para clasificación:

```go
type PEFeatures struct {
    SectionCount        // Número de secciones
    SectionNameEntropy  // Entropía de nombres de secciones
    SuspiciousSections  // Secciones sospechosas
    ImportCount         // Número de imports
    SuspiciousImports   // Imports peligrosos
    Entropy             // Entropía general
    NetworkAPIs         // APIs de red
    ProcessAPIs         // APIs de proceso
    RegistryAPIs        // APIs de registro
    CryptoAPIs          // APIs criptográficas
}
```

### Detección de Anomalías

Detecta comportamientos anómalos mediante:

- **Parent-Child Relationships**: Office -> cmd.exe
- **Port Anomalies**: Conexiones a puertos sospechosos
- **Resource Anomalies**: Uso anómalo de CPU/memoria
- **Temporal Patterns**: Actividad fuera de horario

---

## Inteligencia de Amenazas

### Gestión de IoCs

Sistema de gestión de indicadores de compromiso:

| Tipo | Formato | Uso |
|------|---------|-----|
| Hash | MD5/SHA1/SHA256 | Identificar archivos maliciosos |
| IP | IPv4/IPv6 | Bloquear C2 |
| Domain | Dominio | Bloquear C2 |
| URL | URL completa | Bloquear phishing |

### Fuentes de Inteligencia

- **Embebidas**: IoCs conocidos incluidos
- **Archivos Locales**: JSON con IoCs personalizados
- **Feed Externo**: APIs de MISP u OTX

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
    "parent_pid": 5678,
    "user": "DOMAIN\\user",
    "session_id": 1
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
| GET | `/api/v1/alerts` | Lista de alertas |
| GET | `/api/v1/agents` | Agentes conectados |
| POST | `/api/v1/alerts/:id/action` | Ejecutar acción |
| GET | `/api/v1/quarantine` | Lista de cuarentena |
| GET | `/api/v1/allowlist` | Lista de permitidos |
| GET | `/api/v1/debug/streams` | Debug de streams |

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

### Técnicas Cubiertas

| ID | Técnica | Reglas/Sigma | Heurísticas |
|----|---------|--------------|-------------|
| T1059.001 | PowerShell | sentinel-001, sentinel-002 | heuristic_003 |
| T1055 | Process Injection | edr-011 | heuristic_012 |
| T1003.001 | LSASS Access | edr-013 | - |
| T1547.001 | Registry Run Keys | edr-009 | heuristic_010 |
| T1053 | Scheduled Task | edr-012 | heuristic_011 |
| T1021.002 | SMB Lateral Movement | edr-008 | heuristic_014 |
| T1071 | Application Layer Protocol | edr-010 | heuristic_006 |
| T1486 | Data Encrypted for Impact | edr-006 | heuristic_009 |
| T1566 | Phishing | - | heuristic_002 |
| T1218 | Signed Binary Proxy | - | heuristic_004 |

---

## Despliegue

### Requisitos

- **Servidor**: 2 CPU, 4GB RAM, 50GB SSD
- **ClickHouse**: 1GB RAM mínimo
- **Agente**: Windows 7+, 50MB RAM

### Arquitectura de Despliegue

```
┌─────────────────────────────────────────────────────────────────┐
│                        DMZ/Externa                              │
│  ┌─────────────┐                                                 │
│  │  AGENTE 1   │──┐                                              │
│  │ (Workstation) │  │                                             │
│  └─────────────┘  │                                              │
│                   │                                              │
│  ┌─────────────┐  │    ┌─────────────┐    ┌─────────────────┐   │
│  │  AGENTE 2   │──┼───►│   FIREWALL  │───►│  SENTINEL       │   │
│  │ (Server)    │  │    │    (gRPC)   │    │  SERVER         │   │
│  └─────────────┘  │    └─────────────┘    │  - API REST     │   │
│                   │                        │  - gRPC         │   │
│  ┌─────────────┐  │                        │  - WebSocket    │   │
│  │  AGENTE N   │──┘                        │  - Detección    │   │
│  │ (Endpoint)  │                           └────────┬────────┘   │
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

Sentinel EDR proporciona una arquitectura completa para:

1. **Detección multicapa**: YARA, Sigma, Heurística, ML
2. **Respuesta en tiempo real**: Acciones automatizadas en endpoints
3. **Escalabilidad**: Arquitectura distribuida con ClickHouse
4. **Extensibilidad**: Framework modular para nuevas detecciones
5. **Cumplimiento**: Mapeo completo a MITRE ATT&CK

El sistema está diseñado para ser desplegado en entornos de producción mientras mantiene un bajo impacto en el rendimiento de los endpoints protegidos.
