# Sentinel EDR - Guia de Simulacion de Ataques

Este documento describe como probar el sistema de deteccion Sentinel EDR mediante ataques simulados.

## Requisitos Previos

1. **Servidor en ejecucion**: `.\sentinel-server.exe`
2. **ClickHouse activo**: Verificar conexion en `http://localhost:8123`
3. **UI en ejecucion**: `npm run dev` en el directorio `ui/`

## Metodo 1: Simulacion via REST API (Rapido)

### Opcion A: Script Batch (Windows)
```batch
run_attack_test.bat
```

### Opcion B: Ejecutar manualmente
```powershell
# Ver menu de opciones
.\attack_simulator.exe

# Ejecutar un ataque especifico
.\attack_simulator.exe 1  # Proceso sospechoso
.\attack_simulator.exe 2  # Conexion C2
.\attack_simulator.exe 3  # Puerto no estandar
.\attack_simulator.exe 4  # Masquerading
.\attack_simulator.exe 5  # Todos los ataques
```

## Metodo 2: Ingestion Directa a ClickHouse

Para pruebas mas exhaustivas queinsertan directamente en la base de datos:

```powershell
.\direct_test.exe
```

Este metodo:
- Inserta eventos directamente en ClickHouse
- Genera alertas con diferentes severidades
- Prueba el flujo completo de deteccion

## Escenarios de Ataque Probados

### 1. Proceso Sospechoso (edr-001)
**Simulacion**: Ejecucion de `svch0st.exe` desde `C:\Temp\` con argumentos encodeados

**Indicadores**:
- Nombre: `svch0st.exe`
- Ubicacion: `C:\Temp\`
- Comando: `powershell -encodedcommand`
- No firmado digitalmente

**Esperado**: Alerta HIGH - "Suspicious Process Creation"

### 2. Conexion C2 (edr-010)
**Simulacion**: Conexion a IP maliciosa conocida

**Indicadores**:
- IP: `91.219.236.166`
- Puerto: `4444`
- Proceso: `powershell.exe`

**Esperado**: Alerta CRITICAL - "DNS Tunneling Detection" / "C2 Communication"

### 3. Puerto No Estandar (edr-003)
**Simulacion**: Exfiltracion de datos por puerto 9000

**Indicadores**:
- Puerto: `9000` (no 80, 443, 53, 22)
- Proceso: `upload.exe`

**Esperado**: Alerta HIGH - "Unusual Network Connection"

### 4. Masquerading (edr-014)
**Simulacion**: Suplantacion de `explorer.exe`

**Indicadores**:
- Nombre: `expl0rer.exe` (con ceros)
- Ubicacion: `C:\Temp\`

**Esperado**: Alerta MEDIUM - "Process Masquerading Detected"

### 5. Credential Dumping (edr-007)
**Simulacion**: Ejecucion de Mimikatz

**Indicadores**:
- Nombre: `mimikatz.exe`
- Comando: `sekurlsa::logonpasswords`

**Esperado**: Alerta CRITICAL - "Credential Dumping Activity"

### 6. Ransomware (edr-006)
**Simulacion**: Cifrado masivo de archivos

**Indicadores**:
- Proceso con comportamiento de cifrado
- Extension `.encrypted`

**Esperado**: Alerta CRITICAL - "Ransomware File Encryption"

## Verificacion de Resultados

### Via UI Web
1. Abrir `http://localhost:3002`
2. Ir a seccion **ALERTAS**
3. Filtrar por severidad: Critical, High, Medium, Low

### Via API REST

La API requiere autenticacion con API key (header `X-API-Key`). Usa la misma
clave configurada en `SENTINEL_API_KEY` del servidor.

```powershell
$headers = @{ "X-API-Key" = $env:SENTINEL_API_KEY }

# Ver alertas
Invoke-RestMethod http://localhost:8080/api/v1/alerts -Headers $headers

# Ver eventos
Invoke-RestMethod http://localhost:8080/api/v1/events -Headers $headers

# Ver estadisticas
Invoke-RestMethod http://localhost:8080/api/v1/stats -Headers $headers

# Ver agentes conectados
Invoke-RestMethod http://localhost:8080/api/v1/agents -Headers $headers
```

El simulador (`attack_simulator`) lee `SENTINEL_API_KEY` automaticamente:

```powershell
$env:SENTINEL_API_KEY = "tu-clave"
.\attack_simulator.exe
```

### Via ClickHouse CLI
```sql
-- Ver alertas recientes
SELECT alert_id, severity, title, timestamp FROM sentinel.alerts ORDER BY timestamp DESC LIMIT 20;

-- Ver eventos por tipo
SELECT event_id, event_type, name, timestamp FROM sentinel.events ORDER BY timestamp DESC LIMIT 20;

-- Contar alertas por severidad
SELECT severity, count(*) FROM sentinel.alerts GROUP BY severity;
```

## Reglas Sigma Habilitadas

El motor Sigma tiene las siguientes reglas activas:

| ID | Titulo | Severidad |
|----|--------|-----------|
| edr-001 | Suspicious Process Creation | high |
| edr-006 | Ransomware File Activity | critical |
| edr-007 | Credential Dumping Activity | critical |
| edr-008 | Lateral Movement - WMIExec | high |
| edr-009 | Suspicious Scheduled Task Creation | medium |
| edr-010 | DNS Tunneling Detection | high |
| edr-011 | DLL Search Order Hijacking | medium |
| edr-012 | PowerShell AMSI Bypass | high |
| edr-013 | Browser Credential Theft | high |
| edr-014 | Suspicious Explorer Child Process | medium |
| edr-015 | High Frequency File Deletion | critical |

## Solucion de Problemas

### "Connection refused" al servidor
1. Verificar que `sentinel-server.exe` este ejecutandose
2. Verificar puerto 8080 (HTTP) y 50051 (gRPC)

### "No alerts generated"
1. Verificar conexion a ClickHouse
2. Revisar logs del servidor
3. Verificar que las reglas Sigma se cargaron correctamente

### UI no muestra datos
1. Verificar que la UI tiene permisos CORS
2. Revisar consola del navegador (F12)
3. Verificar endpoint de stats: `http://localhost:8080/api/v1/stats`
