<#
.SYNOPSIS
    Instalador automático de Sentinel EDR Agent para Windows.

.DESCRIPTION
    Descarga e instala Sentinel EDR Agent desde un servidor Sentinel (modo recomendado,
    incluye certificados mTLS) o desde GitHub Releases, verifica el checksum SHA-256
    y registra la tarea programada / servicio en segundo plano.

.EXAMPLE
    # Desde un servidor Sentinel:
    $env:SENTINEL_SERVER_URL="http://192.168.1.10:8080"; $env:SENTINEL_API_KEY="tu-api-key"; irm "https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/scripts/install-agent.ps1" | iex

.EXAMPLE
    # O con parámetros:
    .\install-agent.ps1 -ServerURL "http://192.168.1.10:8080" -ApiKey "tu-api-key"
#>
param(
    [string]$ServerURL = $env:SENTINEL_SERVER_URL,
    [string]$ApiKey    = $env:SENTINEL_API_KEY,
    [string]$GRPCAddr  = $env:SENTINEL_SERVER,
    [string]$Version   = $(if ($env:SENTINEL_VERSION) { $env:SENTINEL_VERSION } else { "latest" }),
    [string]$Repo      = "juansoler/AlcazabaEDR",
    [switch]$Insecure
)

$ErrorActionPreference = "Stop"

# Verificar permisos de Administrador
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Ejecuta PowerShell como Administrador para instalar Sentinel EDR Agent."
    exit 1
}

$InstallDir = "C:\Program Files\Sentinel"
$DataDir    = "C:\ProgramData\Sentinel"
$CertDir    = Join-Path $DataDir "certs"
$BinPath    = Join-Path $InstallDir "sentinel-agent.exe"
$TaskName   = "SentinelEDRAgent"

New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir, $CertDir | Out-Null

# Si se proporciona ServerURL + ApiKey, delegar al instalador dinámico del servidor (incluye mTLS y config)
if (-not [string]::IsNullOrWhiteSpace($ServerURL) -and -not [string]::IsNullOrWhiteSpace($ApiKey)) {
    $ServerURL = $ServerURL.TrimEnd('/')
    Write-Host "[*] Descargando instalador oficial desde $ServerURL..." -ForegroundColor Cyan
    $scriptUrl = "$ServerURL/api/v1/deploy/agent.ps1?api_key=$([uri]::EscapeDataString($ApiKey))"
    Invoke-RestMethod -Uri $scriptUrl -UseBasicParsing | Invoke-Expression
    exit 0
}

# Modo GitHub Releases
Write-Host "[*] Instalando Sentinel EDR Agent desde GitHub ($Repo, version: $Version)..." -ForegroundColor Cyan
if ($Version -eq "latest") {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -UseBasicParsing
    $Version = $release.tag_name
}

$baseDownload = "https://github.com/$Repo/releases/download/$Version"
$assetName    = "sentinel-agent-windows-amd64.exe"
$tmpBin       = Join-Path $env:TEMP $assetName
$tmpSums      = Join-Path $env:TEMP "sentinel-checksums.txt"

Write-Host "[*] Descargando $assetName ($Version)..." -ForegroundColor Cyan
Invoke-WebRequest -Uri "$baseDownload/$assetName" -OutFile $tmpBin -UseBasicParsing
Invoke-WebRequest -Uri "$baseDownload/checksums.txt" -OutFile $tmpSums -UseBasicParsing

$expectedLine = Get-Content $tmpSums | Where-Object { $_ -match $assetName } | Select-Object -First 1
if (-not $expectedLine) {
    throw "No se encontro el checksum para $assetName en checksums.txt"
}
$expectedHash = ($expectedLine -split '\s+')[0].Trim().ToLower()
$actualHash   = (Get-FileHash -Path $tmpBin -Algorithm SHA256).Hash.ToLower()
if ($expectedHash -ne $actualHash) {
    Remove-Item -Force $tmpBin -ErrorAction SilentlyContinue
    throw "Fallo de verificacion SHA-256! Esperado: $expectedHash, Obtenido: $actualHash"
}
Write-Host "[+] Checksum SHA-256 verificado: $actualHash" -ForegroundColor Green

# Detener tarea previa si existe
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Get-Process -Name "sentinel-agent" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Move-Item -Force $tmpBin $BinPath
Remove-Item -Force $tmpSums -ErrorAction SilentlyContinue

if ([string]::IsNullOrWhiteSpace($GRPCAddr)) {
    $GRPCAddr = "127.0.0.1:50051"
}

[Environment]::SetEnvironmentVariable("SENTINEL_SERVER", $GRPCAddr, "Machine")
[Environment]::SetEnvironmentVariable("SENTINEL_CERT_DIR", $CertDir, "Machine")
if ($Insecure) {
    [Environment]::SetEnvironmentVariable("SENTINEL_INSECURE", "true", "Machine")
}

$action    = New-ScheduledTaskAction -Execute $BinPath -WorkingDirectory $DataDir
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "[+] Sentinel EDR Agent ($Version) instalado y ejecutandose como SYSTEM." -ForegroundColor Green
Write-Host "    Binario: $BinPath"
Write-Host "    Servidor gRPC: $GRPCAddr"
Write-Host "    Certificados mTLS: $CertDir"
