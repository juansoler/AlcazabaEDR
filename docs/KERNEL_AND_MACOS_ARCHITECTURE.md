# Arquitectura de Sensores de Kernel y macOS (`P5-02`)

Este documento separa explícitamente lo que está **implementado en el código** de las capacidades que requieren **firma de kernel / entitlements externos** antes de habilitarse en producción.

## 1. Linux — eBPF CO-RE & BPF LSM (`pkg/agent/ebpf`)
- **Estado actual:** Sonda real de capacidades (`ProbeCapabilities()`) que verifica `/sys/kernel/btf/vmlinux` y `/sys/kernel/security/lsm` con degradación automática segura a `proc_connector_fallback`.
- **Siguiente paso operativo:** Añadir programas CO-RE `execve`, `connect`, `openat` (con atribución determinista de PID para canarios/FIM) y `lsm/file_open` para bloqueo preventivo, verificados con `CAP_BPF`/`CAP_PERFMON` en kernels >= 5.8.

## 2. Windows — Minifilter & ELAM (No implementado aún)
- **Estado actual:** Telemetría de usuario/kernel vía **ETW Kernel-Process / Kernel-Registry** (`process_etw_windows.go`, ABI x64 corregida en `P0-02`), PowerShell ScriptBlock/AMSI y FIM `ReadDirectoryChangesW`.
- **Requisitos externos para driver de kernel:** Certificado **EV Code Signing**, proceso de certificación **Microsoft WHQL / Attestation Signing** y arquitectura de minifiltro para atribución determinista de PID en acceso a ficheros/canarios y anti-tampering de proceso (`ObRegisterCallbacks`).

## 3. macOS — Endpoint Security Framework (No implementado aún)
- **Estado actual:** No se declara compatibilidad macOS hasta disponer de binario `darwin` validado. `ebpf.ProbeCapabilities()` devuelve `endpoint_security_planned`.
- **Requisitos externos:** Cuenta Apple Developer Enterprise, **System Extension entitlement `com.apple.developer.endpoint-security.client`** aprobado por Apple y notarización para desplegar `ES_EVENT_TYPE_NOTIFY_EXEC`, `OPEN`, `AUTH_EXEC` y Unified Logs.
