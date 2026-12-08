# Simulacro completo e inofensivo de deteccion y respuesta para Sentinel EDR (Windows)
# Nota: Si Windows Defender bloquea el fichero EICAR de prueba, anade una exclusion
# temporal en Seguridad de Windows para tu carpeta Downloads o %TEMP% durante el test.

Write-Host "=== Sentinel EDR - Simulacro Completo en Endpoint ===" -ForegroundColor Cyan

# 1. FileWatcher + Reputacion de hashes (EICAR en Downloads)
$eicarPath = Join-Path $env:USERPROFILE "Downloads\eicar_sentinel_test.com"
$eicarStr = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
try {
    Set-Content -Path $eicarPath -Value $eicarStr -NoNewline -Encoding ASCII -ErrorAction Stop
    Write-Host "[1/5] EICAR creado en: $eicarPath" -ForegroundColor Yellow
} catch {
    Write-Host "[1/5] EICAR bloqueado por AV local: $($_.Exception.Message)" -ForegroundColor DarkYellow
}

# 2. Heuristica de proceso + Respuesta (binario lookalike en %TEMP% vivo 45s)
$fakeBin = Join-Path $env:TEMP "svch0st.exe"
Copy-Item "$env:SystemRoot\System32\cmd.exe" $fakeBin -Force
$proc = Start-Process -FilePath $fakeBin -ArgumentList "/c timeout /t 45 /nobreak >nul" -PassThru -WindowStyle Hidden
Write-Host "[2/5] Proceso sospechoso lanzado: $fakeBin (PID=$($proc.Id)) - vivo 45s" -ForegroundColor Yellow

# 3. Sigma: PowerShell con -EncodedCommand inofensivo
$cmd = 'Write-Output "Sentinel Sigma Test"'
$b64 = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($cmd))
Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -EncodedCommand $b64" -Wait -WindowStyle Hidden
Write-Host "[3/5] PowerShell -EncodedCommand ejecutado" -ForegroundColor Yellow

# 4. Sigma: Reconocimiento de sistema (whoami /priv + net user)
Start-Process -FilePath "cmd.exe" -ArgumentList "/c whoami /priv >nul 2>&1 & net user >nul 2>&1" -Wait -WindowStyle Hidden
Write-Host "[4/5] Comandos de reconocimiento ejecutados (whoami /priv, net user)" -ForegroundColor Yellow

# 5. Heuristica de red: PowerShell intentando conectar al puerto 4444 (C2 comun) en localhost
Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -Command `"try { `$c = New-Object System.Net.Sockets.TcpClient('127.0.0.1', 4444); `$c.Close() } catch {}`"" -Wait -WindowStyle Hidden
Write-Host "[5/5] Intento de conexion de script interpreter al puerto 4444" -ForegroundColor Yellow

Write-Host ""
Write-Host "Revisa http://localhost:3002 -> Alerts y Events." -ForegroundColor Green
Write-Host "Puedes probar 'Terminate' o 'Quarantine' sobre svch0st.exe (PID=$($proc.Id)) mientras siga vivo." -ForegroundColor Cyan
Write-Host "Pulsa ENTER para limpiar los ficheros de prueba..."
Read-Host

Remove-Item $eicarPath -ErrorAction SilentlyContinue
if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
Remove-Item $fakeBin -ErrorAction SilentlyContinue
Write-Host "Limpieza completada." -ForegroundColor Green
