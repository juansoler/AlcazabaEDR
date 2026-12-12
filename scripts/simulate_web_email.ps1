param(
    [string]$BaseUrl = "http://localhost:8080/api/v1",
    [string]$HostId = "sim-web-email-01"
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

Write-Host "=== Sentinel EDR - Batería de Pruebas en Vivo (Web & Email) ===" -ForegroundColor Cyan

# 1. Protection Status
Write-Host "`n[1/6] Consultando estado de feeds URL y Email Guard..."
$status = Invoke-RestMethod -Uri "$BaseUrl/protection/status" -Method Get -Headers $headers
Write-Host ("  URLs maliciosas: {0} | Dominios: {1} | Correos bloqueados: {2}" -f `
    $status.url_feeds.total_urls, $status.url_feeds.total_domains, $status.blocked_emails)

# 2. Evaluate benign vs malicious heuristic URL
Write-Host "`n[2/6] Evaluando URL benigna vs URL phishing heurística..."
$safeEval = Invoke-RestMethod -Uri "$BaseUrl/evaluate/url" -Method Post -Headers $headers `
    -Body (@{ url = "https://docs.microsoft.com/en-us/windows/security" } | ConvertTo-Json)
Write-Host "  docs.microsoft.com -> verdict=$($safeEval.verdict) score=$($safeEval.score)"

$badEval = Invoke-RestMethod -Uri "$BaseUrl/evaluate/url" -Method Post -Headers $headers `
    -Body (@{ url = "https://user:pass@paypal.verify.login.evil.tk/factura.pdf.exe" } | ConvertTo-Json)
Write-Host "  phishing heuristic -> verdict=$($badEval.verdict) score=$($badEval.score)"

# 3. Custom Blocklist Add -> Evaluate -> Cleanup
Write-Host "`n[3/6] Probando lista negra personalizada (crear, validar y limpiar)..."
$added = Invoke-RestMethod -Uri "$BaseUrl/protection/url-blocklist" -Method Post -Headers $headers `
    -Body (@{ target = "sim-test-evil.invalid"; reason = "Simulacro automatizado"; push_to_agents = $false } | ConvertTo-Json)
$blkEval = Invoke-RestMethod -Uri "$BaseUrl/evaluate/url" -Method Post -Headers $headers `
    -Body (@{ url = "https://portal.sim-test-evil.invalid/login" } | ConvertTo-Json)
Write-Host "  sim-test-evil.invalid -> verdict=$($blkEval.verdict) sources=$($blkEval.sources -join ',')"
$null = Invoke-RestMethod -Uri "$BaseUrl/protection/url-blocklist/$($added.entry.id)" -Method Delete -Headers $headers
Write-Host "  Entrada temporal eliminada."

# 4. Clean email inspection
Write-Host "`n[4/6] Inspeccionando correo electrónico legítimo..."
$cleanEML = "From: colleague@corp.local`r`nSubject: Weekly Sync`r`n`r`nAgenda attached in portal.`r`n"
$cleanRes = Invoke-RestMethod -Uri "$BaseUrl/email/inspect" -Method Post -Headers $headers `
    -Body (@{ host_id = $HostId; raw_eml = $cleanEML } | ConvertTo-Json)
Write-Host "  Correo limpio -> verdict=$($cleanRes.verdict) blocked=$($cleanRes.blocked)"

# 5. Malicious email inspection (SPF/DKIM fail + spoofing + PE disguised as PDF + high entropy)
Write-Host "`n[5/6] Inspeccionando correo malicioso (PE disfrazado de PDF + alta entropía + spoofing)..."
$rng = New-Object byte[] 1024
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rng)
$rng[0] = 0x4D # 'M'
$rng[1] = 0x5A # 'Z'
$b64Att = [Convert]::ToBase64String($rng)
$malEML = @"
From: "ceo@corp.local" <attacker@evil.tk>
Reply-To: payments@offshore.xyz
Subject: Factura urgente pendiente
Authentication-Results: mx.corp.local; spf=fail; dkim=fail; dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="SIMBOUND"

--SIMBOUND
Content-Type: text/html; charset=utf-8

<html><body><a href="https://stealer.tk/auth">https://portal.corp.local/login</a></body></html>
--SIMBOUND
Content-Type: application/pdf; name="factura.pdf"
Content-Disposition: attachment; filename="factura.pdf"
Content-Transfer-Encoding: base64

$b64Att
--SIMBOUND--
"@
$malRes = Invoke-RestMethod -Uri "$BaseUrl/email/inspect" -Method Post -Headers $headers `
    -Body (@{ host_id = $HostId; raw_eml = $malEML } | ConvertTo-Json)
Write-Host "  Correo malicioso -> verdict=$($malRes.verdict) blocked=$($malRes.blocked) score=$($malRes.analysis.risk_score) alert=$($malRes.alert_id)"

# 6. Simulated endpoint URL event via /events
Write-Host "`n[6/6] Enviando evento simulado de acceso a URL maliciosa desde endpoint..."
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$null = Invoke-RestMethod -Uri "$BaseUrl/events" -Method Post -Headers $headers -Body (@{
    event_id   = "sim-url-$now"
    host_id    = $HostId
    event_type = "network"
    timestamp  = $now
    network    = @{
        protocol       = "https"
        remote_address = "https://user:pass@paypal.verify.login.evil.tk/factura.pdf.exe"
        process_name   = "powershell.exe"
        pid            = 9091
    }
} | ConvertTo-Json -Depth 5)
Write-Host "  Evento enviado. Revisa las pestañas 'Alertas' y 'Web y Correo' en la UI." -ForegroundColor Green
