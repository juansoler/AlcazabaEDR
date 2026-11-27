@echo off
REM ========================================================
REM Sentinel EDR - Script de Prueba de Ataque Simulado
REM ========================================================
REM
REM Este script ejecuta varios ataques simulados para
REM probar la deteccion del sistema EDR.
REM
REM IMPORTANTE: Solo para entornos de prueba controlados
REM ========================================================

echo.
echo ===================================================
echo SENTINEL EDR - PRUEBA DE DETECCION DE AMENAZAS
echo ===================================================
echo.
echo Este script simulara varios tipos de ataques para
echo probar que el sistema EDR detecta y genera alertas.
echo.
echo 1. Proceso sospechoso (no firmado, en TEMP)
echo 2. Conexion C2 a IP maliciosa conocida
echo 3. Puerto no estandar (exfiltracion)
echo 4. Masquerading (suplantacion de explorer.exe)
echo 5. TODOS LOS ATAQUES
echo 0. Salir
echo.
echo ===================================================

set /p opcion="Selecciona un ataque [0-5]: "

if "%opcion%"=="0" exit /b

if "%opcion%"=="1" (
    echo.
    echo [1/1] Ejecutando simulacion de proceso sospechoso...
    .\attack_simulator.exe 1
    echo.
    echo ===================================================
    echo RESULTADO: Revisa la UI en http://localhost:3002
    echo Deberias ver alertas de:
    echo   - Proceso no firmado
    echo   - Ubicacion sospechosa (TEMP)
    echo   - Potentially Unwanted Program
    echo ===================================================
)

if "%opcion%"=="2" (
    echo.
    echo [1/1] Ejecutando simulacion de conexion C2...
    .\attack_simulator.exe 2
    echo.
    echo ===================================================
    echo RESULTADO: Revisa la UI en http://localhost:3002
    echo Deberias ver alertas de:
    echo   - Conexion a IP maliciosa
    echo   - Indicators of Compromise (IoC)
    echo   - Command and Control activity
    echo ===================================================
)

if "%opcion%"=="3" (
    echo.
    echo [1/1] Ejecutando simulacion de exfiltracion...
    .\attack_simulator.exe 3
    echo.
    echo ===================================================
    echo RESULTADO: Revisa la UI en http://localhost:3002
    echo Deberias ver alertas de:
    echo   - Puerto no standard
    echo   - Data Exfiltration suspicion
    echo ===================================================
)

if "%opcion%"=="4" (
    echo.
    echo [1/1] Ejecutando simulacion de masquerading...
    .\attack_simulator.exe 4
    echo.
    echo ===================================================
    echo RESULTADO: Revisa la UI en http://localhost:3002
    echo Deberias ver alertas de:
    echo   - Process Masquerading
    echo   - Name mimicking legitimate process
    echo ===================================================
)

if "%opcion%"=="5" (
    echo.
    echo ===================================================
    echo EJECUTANDO TODOS LOS ATAQUES SIMULADOS
    echo ===================================================
    echo.
    echo [1/4] Proceso sospechoso...
    .\attack_simulator.exe 1
    timeout /t 1 /nobreak >nul
    echo.
    echo [2/4] Conexion C2...
    .\attack_simulator.exe 2
    timeout /t 1 /nobreak >nul
    echo.
    echo [3/4] Puerto no estandar...
    .\attack_simulator.exe 3
    timeout /t 1 /nobreak >nul
    echo.
    echo [4/4] Masquerading...
    .\attack_simulator.exe 4
    echo.
    echo ===================================================
    echo TODOS LOS ATAQUES ENVIADOS
    echo ===================================================
    echo.
    echo REVISA LA UI EN http://localhost:3002
    echo.
    echo Debes ver alertas como:
    echo   - edr-001: Suspicious Process Creation (high)
    echo   - edr-006: Ransomware File Activity (critical)
    echo   - edr-007: Credential Dumping Activity (critical)
    echo   - edr-008: Lateral Movement - WMIExec (high)
    echo   - edr-010: DNS Tunneling Detection (high)
    echo   - edr-012: PowerShell AMSI Bypass (high)
    echo   - edr-014: Suspicious Explorer Child Process (medium)
    echo ===================================================
)

echo.
pause
