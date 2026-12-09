<#
.SYNOPSIS
    Instalador automático de Sentinel EDR Server + UI en Windows (Docker Desktop).

.EXAMPLE
    irm "https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/scripts/install-server.ps1" | iex
#>
param(
    [string]$InstallDir = (Join-Path $env:USERPROFILE "sentinel-edr"),
    [string]$RepoURL    = "https://github.com/juansoler/AlcazabaEDR.git"
)

$ErrorActionPreference = "Stop"

foreach ($cmd in @("git", "docker")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        throw "Se requiere '$cmd' instalado en el PATH."
    }
}

if (Test-Path (Join-Path $InstallDir ".git")) {
    Write-Host "[*] Actualizando repositorio en $InstallDir..." -ForegroundColor Cyan
    git -C $InstallDir pull --ff-only
} else {
    Write-Host "[*] Clonando Sentinel EDR en $InstallDir..." -ForegroundColor Cyan
    git clone --depth 1 $RepoURL $InstallDir
}

Push-Location $InstallDir
try {
    if (-not (Test-Path ".env")) {
        Write-Host "[*] Generando .env con claves aleatorias seguras..." -ForegroundColor Cyan
        Copy-Item ".env.example" ".env"
        $apiKey = -join ((1..24) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) })
        $chPass = -join ((1..16) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) })
        $pgPass = -join ((1..16) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) })

        $envContent = Get-Content ".env"
        $envContent = $envContent -replace '^SENTINEL_API_KEY=.*', "SENTINEL_API_KEY=$apiKey"
        $envContent = $envContent -replace '^CLICKHOUSE_PASSWORD=.*', "CLICKHOUSE_PASSWORD=$chPass"
        if ($envContent -match '^POSTGRES_PASSWORD=') {
            $envContent = $envContent -replace '^POSTGRES_PASSWORD=.*', "POSTGRES_PASSWORD=$pgPass"
        } else {
            $envContent += "POSTGRES_PASSWORD=$pgPass"
        }
        Set-Content -Path ".env" -Value $envContent
    }

    if (-not (Test-Path "certs\ca.crt") -or -not (Test-Path "certs\server.crt")) {
        Write-Host "[*] Generando certificados mTLS..." -ForegroundColor Cyan
        if (Get-Command "go" -ErrorAction SilentlyContinue) {
            go run scripts/generate_certs.go
        } else {
            docker run --rm -v "${PWD}:/app" -w /app golang:1.24-alpine go run scripts/generate_certs.go
        }
    }

    Write-Host "[*] Construyendo y arrancando contenedores..." -ForegroundColor Cyan
    docker compose up -d --build

    Write-Host "`n[+] Sentinel EDR Server desplegado correctamente." -ForegroundColor Green
    Write-Host "    Dashboard UI: http://localhost:3002"
    Write-Host "    API REST:     http://localhost:8080/health"
    Write-Host "    gRPC mTLS:    0.0.0.0:50051"
    Get-Content ".env" | Where-Object { $_ -match '^SENTINEL_API_KEY=' }
} finally {
    Pop-Location
}
