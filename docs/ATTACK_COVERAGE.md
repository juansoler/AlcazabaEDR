# Matriz de Cobertura Real MITRE ATT&CK — AlcazabaEDR

## 1. Criterio de Evaluación (Cobertura Demostrada vs. Cobertura Nominal)

En un EDR profesional **la existencia de una regla YAML con una etiqueta `attack.tXXXX` no equivale a cobertura real**. Para evitar una falsa sensación de seguridad, AlcazabaEDR clasifica cada técnica de MITRE ATT&CK Enterprise según tres estados estrictos:

1. **Cubierta y Validada (`VALIDADA`)**: El agente recopila realmente los campos de telemetría requeridos, el motor de detección/correlación evalúa la evidencia de extremo a extremo y existe al menos un escenario automatizado reproducible (`ATK-*`) en `pkg/server/validation` que verifica la detección sin falsos positivos en su contraparte benigna (`BEN-*`).
2. **Cobertura Parcial (`PARCIAL`)**: Se detectan las variantes observables mediante creación de procesos, línea de comandos, FIM, registro, DNS o entropía en espacio de usuario, pero existen variantes evasivas en memoria o llamadas directas al kernel (`syscalls` directas, manipulación de proceso sin línea de comandos) que requieren telemetría de kernel/eBPF planificada en `P2`/`P3`.
3. **No Cubierta (`NO CUBIERTA`)**: El agente carece actualmente del sensor necesario (por ejemplo, `EndpointSecurity` en macOS, `ETW Threat-Intelligence` con firma PPL en Windows o sondas `eBPF LSM` en Linux), o las reglas del corpus SigmaHQ apuntan a una categoría de `logsource` inactiva (`image_load`, `process_access`, `create_remote_thread`, `pipe_created`, `driver_load`).

---

## 2. Resumen Cuantitativo por Táctica (Enterprise ATT&CK)

Resultados verificados de forma reproducible mediante `go test ./pkg/server/validation -v`:

| # | Táctica MITRE ATT&CK | ID Táctica | Escenarios Validados (`TP / Total`) | Recall Validado | Nivel de Madurez Real | Limitación Principal Actual |
|---|---|---|---:|---:|---|---|
| 1 | Initial Access | `TA0001` | `3 / 3` | **100%** | Alta (Correo, Macro/Office, Webshell) | Sin inspección TLS/HTTPS en tránsito en endpoint |
| 2 | Execution | `TA0002` | `3 / 3` | **100%** | Alta (CLI, ScriptBlock 4104, Dropper, Renombrado) | Sin AMSI provider propio para JScript/VBScript/WMI en memoria |
| 3 | Persistence | `TA0003` | `5 / 5` | **100%** | Alta (Run keys, Tasks, Services, FIM, SSH keys) | WMI Event Subscriptions en repositorio CIM sin CLI |
| 4 | Privilege Escalation | `TA0004` | `2 / 2` | **100%** | Media-Alta (UAC bypass, SUID/sudoers Linux) | Exploits de kernel local y robo silencioso de tokens (`OpenProcessToken`) |
| 5 | Defense Evasion | `TA0005` | `6 / 6` | **100%** | Media-Alta (AMSI 4104, Masquerading, LOLBins, Logs, Defender) | `Process Hollowing` / inyección remota en memoria (`T1055`) sin sensor kernel |
| 6 | Credential Access | `TA0006` | `4 / 4` | **100%** | Media-Alta (ProcDump/renombrado, SAM, `/etc/shadow`, herramientas) | Lectura directa de `lsass.exe` vía `NtReadVirtualMemory` sin `process_access` (`Sysmon 10`) |
| 7 | Discovery | `TA0007` | `1 / 1` (ráfaga 4 eventos) | **100%** | Media-Alta (Correlación de ráfagas `seq-recon-burst`) | Consultas LDAP/AD directas vía API Win32 sin utilidades CLI |
| 8 | Lateral Movement | `TA0008` | `2 / 2` | **100%** | Media (WMI remoto, ejecución vía `services.exe` SMB) | Pass-the-Hash / Kerberoasting a nivel de paquetes Kerberos/NTLM |
| 9 | Collection | `TA0009` | `1 / 1` | **100%** | Media (Compresión cifrada en rutas temporales) | Captura de pantalla/portapapeles mediante APIs nativas |
| 10 | Command and Control | `TA0011` | `2 / 2` | **100%** | Alta (DNS ETW/OAST, binario temporal con salida C2, feeds URL) | Beaconing HTTPS lento desde procesos legítimos inyectados |
| 11 | Exfiltration | `TA0010` | `2 / 2` | **100%** | Alta (Secuencias `Recon -> Egress` y `Temp Exec -> Egress` + tasa red) | Exfiltración esteganográfica o sobre SaaS corporativo permitido sin DLP |
| 12 | Impact | `TA0040` | `1 / 1` (cadena multi-etapa) | **100%** | Muy Alta (Canarios + Entropía/Magic-bytes + Precursores VSS) | Wipers de MBR/partición raw (`\\.\PhysicalDrive0`) |

---

## 3. Matriz Detallada de Técnicas y Pruebas Asociadas

### 3.1. Técnicas Cubiertas y Validadas (`VALIDADA` / `PARCIAL` con prueba E2E)

| Táctica | Técnica ATT&CK | Nombre | Plataforma | Estado | Motores y Reglas que la Detectan | Prueba Positiva | Prueba Negativa (Anti-FP) |
|---|---|---|---|---|---|---|---|
| `TA0001` | `T1566.001` | Spearphishing Attachment (SPF/DMARC + doble extensión) | Win / Linux | **VALIDADA** | `email_guard` (`email/malicious_attachment`) | `ATK-01` | `BEN-12` |
| `TA0001` | `T1566.001` | Spearphishing Macro (`Office -> Shell -> Red Externa`) | Windows | **VALIDADA** | `sequence_correlator` (`seq-office-shell-net`), `edr-001`, SigmaHQ `438025f9` | `ATK-02` | `BEN-11`, `BEN-12`, `BEN-13` |
| `TA0001` | `T1505.003` | Server Software Component: Web Shell (`w3wp/apache -> shell`) | Win / Linux | **VALIDADA** | `pipeline` (`webserver_spawns_shell`), SigmaHQ `8202070f` | `ATK-27`, `ATK-18` | `BEN-14` (`w3wp -> csc.exe`) |
| `TA0002` | `T1059.001` | PowerShell Oculto / Codificado (incl. binario renombrado) | Windows | **VALIDADA** | `edr-001`, `pipeline` (`encoded_or_hidden_script_execution`), SigmaHQ `fb843269` | `ATK-03`, `ATK-26` | `BEN-02`, `BEN-04`, `BEN-20` |
| `TA0002` | `T1204.002` | User Execution: Malicious File (`Drop -> Exec <= 120s`) | Win / Linux | **VALIDADA** | `sequence_correlator` (`seq-dropper-exec`), YARA-X en tiempo real | `ATK-04` | `BEN-16` |
| `TA0003` | `T1547.001` | Registry Run Keys / Startup Folder (ETW Kernel Registry) | Windows | **VALIDADA** | `edr-017`, `registry/set`, SigmaHQ `02ee49e2`, `20f0ee37` | `ATK-06` | — |
| `TA0003` | `T1053.005` | Scheduled Task (`schtasks /create` en ruta sospechosa + STUI FIM) | Windows | **VALIDADA** | SigmaHQ `81325ce1`, `fim` + `STUI` (`TestMasterEngine_FIM_STUI_*`) | `ATK-07` | Tareas firmadas Microsoft (`OneDrive`) |
| `TA0003` | `T1543.003` | Windows Service (`sc.exe create` hacia ruta de usuario) | Windows | **VALIDADA** | SigmaHQ `17a1be64` | `ATK-08` | `BEN-15` |
| `TA0003` | `T1574.006` | Dynamic Linker Hijacking (`/etc/ld.so.preload`) | Linux | **VALIDADA** | `fim/modified` (crítico), `edr-019`, `pipeline` | `ATK-09` | `BEN-19` |
| `TA0003` | `T1098.004` | SSH Authorized Keys Manipulation | Linux | **VALIDADA** | `edr-019`, `pipeline` (`unauthorized_persistence_tamper`) | `ATK-30` | `BEN-19` |
| `TA0004` | `T1548.002` | Bypass User Account Control (`fodhelper.exe -> cmd.exe`) | Windows | **VALIDADA** | SigmaHQ `7f741dcf` | `ATK-10` | `BEN-01` |
| `TA0004` | `T1548.001` | Setuid and Setgid (`chmod u+s /tmp/...`) | Linux | **VALIDADA** | SigmaHQ `6419afd1` | `ATK-11` | `BEN-19` |
| `TA0005` | `T1562.001` | Disable or Modify Tools (AMSI ScriptBlock 4104 & Defender) | Windows | **PARCIAL** | `edr-018` (Event 4104), SigmaHQ `1ec65a5f` (`Set-MpPreference`) | `ATK-05`, `ATK-15` | `BEN-05` (`FromBase64String` benigno) |
| `TA0005` | `T1036.005` | Masquerading: Match Legitimate Name or Location (`svch0st.exe`) | Win / Linux | **VALIDADA** | `pipeline` (`lookalike_system_binary_name`, `system_binary_outside_system_dir`) | `ATK-12` | `BEN-15` |
| `TA0005` | `T1036.003` | Rename System Utilities (LOLBin renombrado ejecutando DLL/script) | Windows | **PARCIAL** | `pipeline` (`renamed_lolbin_dll_export_exec`, `encoded_or_hidden_script_execution`), SigmaHQ `2569ed8c` | `ATK-25`, `ATK-26`, `ATK-31` | `BEN-03` (`Control_RunDLL *.cpl`) |
| `TA0005` | `T1218.010` | System Binary Proxy Execution: `Regsvr32` / `Mshta` | Windows | **VALIDADA** | SigmaHQ `2dd2c217`, `edr-014` | `ATK-13` | `BEN-03` |
| `TA0005` | `T1070.001` | Indicator Removal: Clear Windows Event Logs (`wevtutil cl`) | Windows | **VALIDADA** | SigmaHQ `cc36992a` | `ATK-14` | `BEN-18` |
| `TA0006` | `T1003.001` | OS Credential Dumping: LSASS Memory (herramientas y flags `-ma`) | Windows | **PARCIAL** | `edr-007`, `pipeline` (`credential_theft_tool`, `credential_dump_command_args`), SigmaHQ `5afee48e`, `4a0b2c7e` | `ATK-16`, `ATK-31` | `BEN-07` (`crash-dumping`), `BEN-08` (`pg_dump`), `BEN-09` (`lsass -> efsui`) |
| `TA0006` | `T1003.002` | Security Account Manager (`reg save HKLM\SAM`) | Windows | **VALIDADA** | SigmaHQ `fd877b94`, `pipeline` (`credential_dump_command_args`) | `ATK-17` | — |
| `TA0006` | `T1003.008` | `/etc/passwd` and `/etc/shadow` (`cp /etc/shadow /tmp/...`) | Linux | **PARCIAL** | SigmaHQ `30bcce26`, `pipeline` (`credential_dump_command_args`) | `ATK-18` | `BEN-19` |
| `TA0007` | `T1087.002` | Domain/Local Account Discovery Burst (`>=3` comandos en árbol) | Win / Linux | **VALIDADA** | `sequence_correlator` (`seq-recon-burst`), SigmaHQ `5cc90652`, `d95de845` | `ATK-19` | `BEN-10` (`whoami` aislado) |
| `TA0008` | `T1047` | Windows Management Instrumentation (`wmic /node:... process call create`) | Windows | **VALIDADA** | `edr-008`, SigmaHQ `7773b877`, `3c89a1e8` | `ATK-20` | `BEN-06` (`wmic os get Caption`) |
| `TA0008` | `T1569.002` | Service Execution (`services.exe` lanzando binario en `Users\Public`) | Windows | **VALIDADA** | `pipeline` (`service_control_spawns_user_writable`), SigmaHQ `883faa95` | `ATK-28` | `BEN-15` |
| `TA0009` | `T1560.001` | Archive Collected Data: Archive via Utility (`7z -p -mhe=on`) | Win / Linux | **VALIDADA** | SigmaHQ `9fbf5927` | `ATK-21` | `BEN-16` |
| `TA0011` | `T1071.004` | Application Layer Protocol: DNS (ETW `Microsoft-Windows-DNS-Client`) | Win / Linux | **VALIDADA** | `edr-016`, `edr-010`, `url_reputation` | `ATK-22` | `BEN-17` (`github.com`) |
| `TA0011` | `T1071.001` | Web Protocols: Binario no confiable abriendo canal C2 externo | Win / Linux | **VALIDADA** | `sequence_correlator` (`seq-temp-exec-egress`), feeds URLhaus/ThreatFox | `ATK-29` | `BEN-12`, `BEN-17` |
| `TA0010` | `T1041` | Exfiltration Over C2 Channel (en el mismo subárbol de procesos) | Win / Linux | **VALIDADA** | `sequence_correlator` (`seq-discovery-exfil`, `seq-temp-exec-egress`), `behavior/net_exfil_anomaly` | `ATK-23`, `ATK-32` | `BEN-10`, `BEN-11` |
| `TA0040` | `T1486` / `T1490` | Data Encrypted for Impact + Inhibit System Recovery | Win / Linux | **VALIDADA** | `edr-015`, `behavior/canary_hit`, `behavior/entropy_burst`, `seq-ransomware-precursor` | `ATK-24`, `TestE2E_CanaryHit*` | `BEN-18` (`vssadmin list`, `bcdedit /enum`) |

---

### 3.2. Brechas Conocidas (`NO CUBIERTA` — Planificadas en Fases P2 y P3)

Las siguientes técnicas **no están cubiertas actualmente** y no deben declararse cubiertas ante un cliente o auditor externo hasta completar los sensores de kernel de la hoja de ruta ([ROADMAP.md](file:///c:/Users/Admin/Documents/sentinel/docs/ROADMAP.md)):

| Técnica ATT&CK | Nombre | Causa Técnica Exacta en el Código Actual | Solución Planificada (`ROADMAP.md`) |
|---|---|---|---|
| `T1055.001` / `T1055.012` | Process Injection / Process Hollowing | El agente no consume `Kernel-Threat-Intelligence` ETW ni callbacks de kernel (`ObRegisterCallbacks`), y `11` reglas `create_remote_thread` + `23` reglas `process_access` en `rules/sigma` están inactivas. | Sensor ETW `Threat-Intelligence` / Sysmon bridge (`P2`) y minifiltro/driver firmado (`P3`). |
| `T1003.001` *(variante API directa)* | Direct In-Memory LSASS Handle Access (`MiniDumpWriteDump` propio) | Si un binario propio sin flags CLI conocidos abre `PROCESS_VM_READ` sobre `lsass.exe` directamente mediante `NtOpenProcess`, no existe evento `process_access` (`EventID 10`). | Sensor de apertura de handles sobre `lsass.exe` / integración de canal Sysmon EventID 10 (`P2`). |
| `T1574.001` / `T1574.002` | DLL Side-Loading (en tiempo de carga de imagen) | `99` reglas SigmaHQ de categoría `image_load` no se evalúan porque ETW `ImageLoad` no está suscrito para evitar tormentas de eventos sin filtrado previo en agente. | Suscripción selectiva ETW `ImageLoad` filtrada en agente a DLLs no firmadas cargadas por binarios firmados (`P2`). |
| `T1014` / `T1547.006` | Rootkit / Kernel Modules and Extensions | `10` reglas `driver_load` inactivas en Windows; en Linux no hay sonda `finit_module` / `init_module` vía eBPF. | Telemetría de carga de drivers Windows (Event 7045 / ETW) y sonda eBPF `kprobe/security_kernel_module_request` (`P3`). |
| Todas en **macOS** | Cobertura Endpoint en macOS (`darwin`) | Aunque `sigma.go:559` traduce `darwin -> macos`, **no existe `cmd/agent/main_darwin.go` ni colector `EndpointSecurity`**. | Agente macOS basado en `EndpointSecurity` framework (`ES_EVENT_TYPE_NOTIFY_EXEC`, `OPEN`, `MMAP`) (`P3`). |
