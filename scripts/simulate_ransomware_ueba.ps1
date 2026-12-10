param(
    [string]$BaseUrl = "http://localhost:8080/api/v1",
    [string]$HostId = "sim-ransomware-01"
)

$ErrorActionPreference = "Stop"

function Get-SentinelApiKey {
    if ($env:SENTINEL_API_KEY) { return $env:SENTINEL_API_KEY.Trim() }
    $envPath = Join-Path (Split-Path $PSScriptRoot -Parent) ".env"
    if (Test-Path $envPath) {
        foreach ($line in Get-Content $envPath) {
            if ($line -match '^\s*SENTINEL_API_KEY\s*=\s*(.+?)\s*$') {
                return $Matches[1].Trim('"').Trim("'")
            }
        }
    }
    throw "SENTINEL_API_KEY not found in environment or .env"
}

$apiKey = Get-SentinelApiKey
$headers = @{
    "X-API-Key"    = $apiKey
    "Content-Type" = "application/json"
}

function Send-SimEvent($bodyObj) {
    $json = $bodyObj | ConvertTo-Json -Depth 6 -Compress
    $null = Invoke-RestMethod -Uri "$BaseUrl/events" -Method Post -Headers $headers -Body $json
}

$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

Write-Host "[1/5] Sending Canary Hit event..."
$canaryPayload = @{
    kind           = "canary_hit"
    pid            = 7101
    process_name   = "poly_locker_sim.exe"
    process_path   = "C:\Users\Admin\AppData\Local\Temp\poly_locker_sim.exe"
    sha256         = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    signed_valid   = $false
    risk_score     = 100
    severity       = "critical"
    files_affected = 1
    dirs_affected  = 1
    auto_suspended = $true
    sample_paths   = @("C:\Users\Admin\Documents\!00_a1b2c3_report.docx")
    reasons        = @(
        "Modificación/eliminación de archivo canario (+95)",
        "Binario nunca visto sin firma digital válida (+25)",
        "Ejecución desde ruta de usuario o temporal (+15)"
    )
    timestamp      = $now
} | ConvertTo-Json -Compress

Send-SimEvent @{
    event_id   = "sim-canary-$now"
    host_id    = $HostId
    event_type = "hash"
    timestamp  = $now
    hash       = @{
        file_path    = "C:\Users\Admin\Documents\!00_a1b2c3_report.docx"
        sha256       = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        process_name = "beh:$canaryPayload"
        pid          = 7101
    }
}

Write-Host "[2/5] Sending Polymorphic Ransomware Kill Chain (vssadmin + entropy_burst)..."
Send-SimEvent @{
    event_id   = "sim-vss-$now"
    host_id    = $HostId
    event_type = "process"
    timestamp  = $now
    process    = @{
        pid          = 7200
        name         = "vssadmin.exe"
        path         = "C:\Windows\System32\vssadmin.exe"
        command_line = "vssadmin.exe delete shadows /all /quiet"
        parent_name  = "powershell.exe"
        user         = "CORP\victim"
    }
}

$burstPayload = @{
    kind              = "entropy_burst"
    pid               = 7201
    process_name      = "svchost_update.exe"
    process_path      = "C:\Users\Public\svchost_update.exe"
    sha256            = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    signed_valid      = $false
    risk_score        = 90
    severity          = "critical"
    files_affected    = 24
    dirs_affected     = 4
    avg_entropy_delta = 2.85
    auto_suspended    = $true
    sample_paths      = @(
        "C:\Users\Admin\Documents\contabilidad_2026.xlsx.locked",
        "C:\Users\Admin\Documents\contratos\cliente_01.pdf.locked",
        "C:\Users\Admin\Desktop\presupuesto.docx.locked"
    )
    reasons           = @(
        "Ráfaga de alta entropía / pérdida de magic bytes (+65)",
        "Afectación transversal de >=3 directorios (+20)",
        "Binario nunca visto sin firma digital válida (+25)"
    )
    timestamp         = $now + 2
} | ConvertTo-Json -Compress

Send-SimEvent @{
    event_id   = "sim-entropy-$now"
    host_id    = $HostId
    event_type = "hash"
    timestamp  = $now + 2
    hash       = @{
        file_path    = "C:\Users\Public\svchost_update.exe"
        sha256       = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        process_name = "beh:$burstPayload"
        pid          = 7201
    }
}

Write-Host "[3/5] Sending Sustained CPU Anomaly (without preaviso)..."
$cpuPayload = @{
    kind           = "cpu_anomaly"
    pid            = 7301
    process_name   = "nightly_backup_custom.exe"
    process_path   = "C:\Tools\Backup\nightly_backup_custom.exe"
    sha256         = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    signed_valid   = $false
    risk_score     = 75
    severity       = "high"
    rate_value     = 84.2
    baseline_value = 5.1
    auto_suspended = $true
    reasons        = @(
        "Consumo sostenido anómalo de CPU sin preaviso (+35)",
        "Binario nunca visto sin firma digital válida (+25)"
    )
    timestamp      = $now + 3
} | ConvertTo-Json -Compress

Send-SimEvent @{
    event_id   = "sim-cpu-$now"
    host_id    = $HostId
    event_type = "hash"
    timestamp  = $now + 3
    hash       = @{
        file_path    = "C:\Tools\Backup\nightly_backup_custom.exe"
        sha256       = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        process_name = "beh:$cpuPayload"
        pid          = 7301
    }
}

Write-Host "[4/5] Training UEBA hourly baseline (7 normal samples) and firing 3 spikes..."
for ($i = 0; $i -lt 7; $i++) {
    $t = $now - 600 + ($i * 30)
    Send-SimEvent @{
        event_id   = "sim-ueba-learn-$now-$i"
        host_id    = $HostId
        event_type = "resource"
        timestamp  = $t
        resource   = @{
            pid          = 100
            process_name = "host_summary"
            cpu_percent  = 4.8 + ($i % 2) * 0.4
            memory_bytes = 4294967296
            thread_count = 140
        }
    }
}
for ($i = 0; $i -lt 3; $i++) {
    $t = $now - 100 + ($i * 15)
    Send-SimEvent @{
        event_id   = "sim-ueba-spike-$now-$i"
        host_id    = $HostId
        event_type = "resource"
        timestamp  = $t
        resource   = @{
            pid          = 7400
            process_name = "C:\Temp\unknown_worker.exe"
            cpu_percent  = 83.5 + $i
            memory_bytes = 4594967296
            thread_count = 155
        }
    }
}

Write-Host "[5/5] Creating sample Maintenance Window ('Preaviso')..."
$mwBody = @{
    host_id          = $HostId
    name             = "Backup Nocturno 02:00h"
    process_path     = "C:\Program Files\Veeam\Backup\VeeamAgent.exe"
    expected_signer  = "Veeam"
    cron_expr        = "0 2 * * *"
    duration_minutes = 90
    max_cpu_percent  = 95
    max_disk_mbps    = 500
} | ConvertTo-Json -Compress

$mwResp = Invoke-RestMethod -Uri "$BaseUrl/maintenance-windows" -Method Post -Headers $headers -Body $mwBody
Write-Host "Created preaviso: $($mwResp.id) ($($mwResp.name))"
Write-Host "Simulation complete! Check http://localhost:3002 -> Alertas & Preavisos y UEBA."
