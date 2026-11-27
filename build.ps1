@echo off
REM Sentinel EDR - Windows Build Script
REM Uso: .\build.ps1 [agent|server|all]

echo 🛡️  Sentinel EDR - Windows Build
echo ==============================

if "%1"=="agent" (
    echo 📦 Compilando agente para Windows...
    go build -o bin\agent-windows.exe -ldflags "-H=windowsgui" .\cmd\agent\main_windows.go
    if %errorlevel%==0 (
        echo ✅ Agente compilado: bin\agent-windows.exe
    ) else (
        echo ❌ Error compilando agente
        exit /b 1
    )
) else if "%1"=="server" (
    echo 📦 Compilando servidor...
    go build -o bin\server.exe .\cmd\server\main.go
    if %errorlevel%==0 (
        echo ✅ Servidor compilado: bin\server.exe
    ) else (
        echo ❌ Error compilando servidor
        exit /b 1
    )
) else if "%1"=="demo" (
    echo 📦 Compilando demo de ataque...
    go build -o bin\attack_demo.exe .\cmd\test\demo.go
    if %errorlevel%==0 (
        echo ✅ Demo compilado: bin\attack_demo.exe
    ) else (
        echo ❌ Error compilando demo
        exit /b 1
    )
) else if "%1"=="all" (
    echo 📦 Compilando todo...
    go build -o bin\agent-windows.exe -ldflags "-H=windowsgui" .\cmd\agent\main_windows.go
    go build -o bin\server.exe .\cmd\server\main.go
    go build -o bin\attack_demo.exe .\cmd\test\demo.go
    echo ✅ Todo compilado
    echo.
    echo Archivos generados:
    echo   - bin\agent-windows.exe (agente)
    echo   - bin\server.exe (servidor)
    echo   - bin\attack_demo.exe (demo)
) else (
    echo.
    echo Uso: build.ps1 [comando]
    echo.
    echo Comandos:
    echo   agent   - Compilar solo el agente
    echo   server  - Compilar solo el servidor
    echo   demo    - Compilar demo de ataque
    echo   all     - Compilar todo ( defecto )
    echo.
    echo Ejemplos:
    echo   .\build.ps1 agent
    echo   .\build.ps1 all
    echo.
)
