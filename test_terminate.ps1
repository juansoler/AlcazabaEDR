<#
.SYNOPSIS
    Test script para verificar que las acciones de terminacion funcionan
#>

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "SENTINEL EDR - Test de Terminar Proceso" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host ""

# Paso 1: Verificar servidor
Write-Host "[1/5] Verificando servidor..." -ForegroundColor Yellow
try {
    $stats = Invoke-RestMethod -Uri "http://localhost:8080/api/v1/stats" -Method Get
    Write-Host "[OK] Servidor encontrado" -ForegroundColor Green
} catch {
    Write-Host "[ERROR] Servidor no disponible: $_" -ForegroundColor Red
    exit 1
}

# Paso 2: Verificar agentes conectados
Write-Host ""
Write-Host "[2/5] Verificando agentes..." -ForegroundColor Yellow
try {
    $streams = Invoke-RestMethod -Uri "http://localhost:8080/api/v1/debug/streams" -Method Get
    Write-Host "    Streams activos: $($streams.stream_count)" -ForegroundColor Gray
    Write-Host "    Hosts: $($streams.hosts -join ', ')" -ForegroundColor Gray

    if ($streams.stream_count -eq 0) {
        Write-Host "[ERROR] No hay agentes conectados" -ForegroundColor Red
        exit 1
    }
    $hostID = $streams.hosts[0]
    Write-Host "[OK] Usando host: $hostID" -ForegroundColor Green
} catch {
    Write-Host "[ERROR] $_" -ForegroundColor Red
    exit 1
}

# Paso 3: Iniciar proceso de prueba
Write-Host ""
Write-Host "[3/5] Iniciando proceso de prueba..." -ForegroundColor Yellow
$proc = Start-Process -FilePath "powershell" -ArgumentList "-Command", "Start-Sleep -Seconds 300" -PassThru -NoNewWindow
$testPid = $proc.Id
Write-Host "[OK] Proceso iniciado: PID=$testPid" -ForegroundColor Green
Write-Host "    (Este proceso se cerrara automaticamente si la accion funciona)" -ForegroundColor Gray

# Paso 4: Enviar accion de TERMINATE
Write-Host ""
Write-Host "[4/5] Enviando accion TERMINATE para PID=$testPid..." -ForegroundColor Yellow

$actionBody = @{
    host_id = $hostID
    action_type = "terminate"
    target_id = $testPid.ToString()
    target_type = "process"
    reason = "Test automatico de terminacion"
} | ConvertTo-Json

Write-Host "    Enviando a: http://localhost:8080/api/v1/test/action" -ForegroundColor Gray
Write-Host "    Body: $actionBody" -ForegroundColor Gray

try {
    $actionResponse = Invoke-RestMethod -Uri "http://localhost:8080/api/v1/test/action" -Method Post -Body $actionBody -ContentType "application/json"
    Write-Host "[RESPONSE]" -ForegroundColor Cyan
    Write-Host "    Status: $($actionResponse.status)" -ForegroundColor Gray
    Write-Host "    ActionID: $($actionResponse.action_id)" -ForegroundColor Gray
    Write-Host "    Message: $($actionResponse.message)" -ForegroundColor Gray

    if ($actionResponse.status -ne "sent") {
        Write-Host "[WARN] La accion no fue enviada correctamente" -ForegroundColor Yellow
    }
} catch {
    Write-Host "[ERROR] $_" -ForegroundColor Red
    $errorDetails = $_.Exception.Response
    if ($errorDetails) {
        $reader = New-Object System.IO.StreamReader($errorDetails.GetResponseStream())
        $errorContent = $reader.ReadToEnd()
        Write-Host "    Response: $errorContent" -ForegroundColor Red
    }
}

# Paso 5: Verificar proceso
Write-Host ""
Write-Host "[5/5] Verificando proceso (esperando 3 segundos)..." -ForegroundColor Yellow
Start-Sleep -Seconds 3

$procExists = Get-Process -Id $testPid -ErrorAction SilentlyContinue
if ($procExists) {
    Write-Host "[FALLO] El proceso PID=$testPid TODAVIA esta ejecutandose" -ForegroundColor Red
    Write-Host ""
    Write-Host "REVISA LOS LOGS:" -ForegroundColor Cyan
    Write-Host "  - Servidor: Busca 'TEST ACTION'" -ForegroundColor Gray
    Write-Host "  - Agente: Busca 'Received action' y 'terminate'" -ForegroundColor Gray
    Write-Host ""
    Write-Host "POSIBLES PROBLEMAS:" -ForegroundColor Red
    Write-Host "  1. El agente no esta procesando acciones" -ForegroundColor White
    Write-Host "  2. Error en el parseo de parametros JSON" -ForegroundColor White
    Write-Host "  3. El proceso tiene privilegios elevados" -ForegroundColor White
} else {
    Write-Host "[EXITO] El proceso PID=$testPid FUE TERMINADO" -ForegroundColor Green
}

Write-Host ""
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "RESULTADO" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "Proceso de prueba: PID=$testPid"
Write-Host "HostID: $hostID"
Write-Host "Accion: terminate"
Write-Host ""
