# Integración Bidireccional AlcazabaEDR ↔ Wazuh (4.x y 5.x)

AlcazabaEDR integra Wazuh como un ecosistema SIEM/XDR complementario:

- **AlcazabaEDR** aporta telemetría profunda de endpoint, motores Sigma/YARA, UEBA, detección de ransomware, Threat Intelligence y respuesta contenida.
- **Wazuh** aporta SIEM centralizado, FIM/Syscheck, auditoría de autenticación, SCA, vulnerabilidades y correlación de logs.

## Arquitectura y flujo bidireccional

```mermaid
flowchart LR
    subgraph W["Wazuh (4.x / 5.x)"]
        WM["Wazuh Manager API (:55000)"]
        WI["Wazuh Indexer API (:9200)"]
        WINT["Wazuh Integrator (custom-alcazaba)"]
        WAG["Wazuh Agent (localfile JSON)"]
    end

    subgraph A["AlcazabaEDR Server"]
        ING["POST /api/v1/ingest/wazuh (Token + HMAC + Anti-replay)"]
        PAR["pkg/server/external/wazuh.go (4.x & 5.x + Anti-bucle)"]
        EXP["pkg/server/wazuh/exporter.go (JSONL rotatorio + Webhook)"]
        COR["pkg/server/wazuh/correlator.go (7 reglas XDR)"]
        CTX["ContextCache + HostMapper"]
        RSP["ResponseCoordinator (dry-run por defecto)"]
        ALT["AlertService -> ClickHouse -> WS"]
    end

    WINT -->|"JSON + X-Wazuh-Token / HMAC"| ING --> PAR --> ALT
    PAR --> COR
    ALT -->|"Alertas propias (no wazuh)"| EXP -->|"alcazaba-alerts.jsonl"| WAG
    EXP --> COR
    WM <-->|"JWT: agentes, SCA, paquetes, AR"| CTX
    WI <-->|"OpenSearch: alertas e índices 4.x/5.x"| CTX
    COR -->|"Incidentes unificados"| ALT
    RSP -->|"Confirmación explícita"| WM
```

## Compatibilidad Wazuh 4.x y 5.x

| Aspecto | Wazuh 4.x | Wazuh 5.x |
|---------|-----------|-----------|
| Índice alertas/eventos | `wazuh-alerts-*` (configurable) | `wazuh-events-v5-*` (configurable) |
| Índice vulnerabilidades | `wazuh-states-vulnerabilities-*` | `wazuh-states-vulnerabilities-*` |
| Campo timestamp | `timestamp` | `@timestamp` |
| Identidad agente | `agent.id`, `agent.name`, `agent.ip` | `wazuh.agent.*` / `host.*` |
| Severidad | `rule.level` (0–15) | `event.severity_name` / `wazuh.rule.*` |
| Detección | Automática (`generation: "auto"`) | Automática (`generation: "auto"`) |

## Seguridad integrada

1. **Autenticación independiente**: `POST /api/v1/ingest/wazuh` utiliza `X-Wazuh-Token` (separado de `SENTINEL_API_KEY`). Soporta rotación y revocación desde el panel.
2. **Firma HMAC opcional + anti-replay**: `X-Wazuh-Signature: sha256=<hex>` sobre `<X-Wazuh-Timestamp>.<body>`, ventana de ±5 minutos y caché de nonces/firmas.
3. **Cifrado en reposo**: las credenciales y claves TLS se cifran con **AES-256-GCM** en PostgreSQL (`app_settings`) o en `data/wazuh/config.enc.json` (modo dev).
4. **Sin secretos en frontend**: ninguna credencial de Wazuh usa `NEXT_PUBLIC_*` ni se devuelve en texto plano por la API.
5. **Protección SSRF**: validación de URLs + control en tiempo de `Dial` (bloquea `169.254.169.254`, link-local, multicast, loopback por defecto y credenciales embebidas).
6. **Prevención de bucles (3 capas)**:
   - Marcador explícito `integration: "alcazaba_edr"` / `alcazaba_origin: true`.
   - Decoder `alcazaba*` o grupo `alcazaba_edr`.
   - Rango de reglas `100500–100599`.
   - Adicionalmente, el exportador nunca reenvía alertas con `source == "wazuh"`.
7. **Seguridad de respuesta**:
   - `EvaluateAutoPrevention` bloquea explícitamente cualquier auto-contención destructiva sobre alertas importadas de Wazuh.
   - `POST /api/v1/wazuh/actions` opera en modo **simulación (`dry_run`) por defecto** y exige `confirmed: true`.

## Instalación en Wazuh Manager (standalone)

Los artefactos listos para instalar están en `deploy/wazuh/`:

- `custom-alcazaba` y `custom-alcazaba.py` (Wazuh Integrator)
- `alcazaba_decoders.xml`
- `alcazaba_rules.xml` (reglas `100500–100599`)
- `ossec.conf.snippet.xml`
- `install-wazuh-integration.sh`

```bash
cd deploy/wazuh
sudo bash install-wazuh-integration.sh
# Revisar ossec.conf.snippet.xml y añadir los bloques a /var/ossec/etc/ossec.conf
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

El instalador crea automáticamente una copia de seguridad fechada de `/var/ossec/etc/ossec.conf` antes de instalar cualquier fichero.

## Variables de entorno opcionales (Docker Compose)

Ver `.env.example` y `docker-compose.yml`: todas las variables `WAZUH_*` son opcionales y están desactivadas por defecto (`WAZUH_ENABLED=false`).
