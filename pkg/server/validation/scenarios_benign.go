package validation

import (
	"fmt"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/response"
)

const (
	testBaseUnix = int64(1797000000)
	benignSHA256 = "1111111111111111111111111111111111111111111111111111111111111111"
	adminSHA256  = "2222222222222222222222222222222222222222222222222222222222222222"
)

func makeProcEvent(id, host string, ts int64, pid, ppid int32, name, path, cmd, parentName, parentPath, user, sha string) *pb.Event {
	return &pb.Event{
		EventId:   id,
		HostId:    host,
		EventType: pb.EventType_EVENT_TYPE_PROCESS,
		Timestamp: ts,
		EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
			Pid:         pid,
			ParentPid:   ppid,
			Name:        name,
			Path:        path,
			CommandLine: cmd,
			ParentName:  parentName,
			ParentPath:  parentPath,
			User:        user,
			Hash:        sha,
			Timestamp:   ts,
		}},
	}
}

func makeNetEvent(id, host string, ts int64, pid int32, procPath, proto, srcIP string, srcPort int32, dstIP string, dstPort int32, state string) *pb.Event {
	return &pb.Event{
		EventId:   id,
		HostId:    host,
		EventType: pb.EventType_EVENT_TYPE_NETWORK,
		Timestamp: ts,
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Pid:           pid,
			ProcessName:   procPath,
			Protocol:      proto,
			LocalAddress:  srcIP,
			LocalPort:     srcPort,
			RemoteAddress: dstIP,
			RemotePort:    dstPort,
			State:         state,
			Timestamp:     ts,
		}},
	}
}

func makeHashEvent(id, host string, ts int64, pid int32, filePath, procName, sha string, size int64) *pb.Event {
	return &pb.Event{
		EventId:   id,
		HostId:    host,
		EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: ts,
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			Pid:         pid,
			FilePath:    filePath,
			ProcessName: procName,
			Sha256:      sha,
			FileSize:    size,
			Timestamp:   ts,
		}},
	}
}

func warmupNormalHostEvents(host string, baseTS int64, count int) []*pb.Event {
	out := make([]*pb.Event, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, makeProcEvent(
			fmt.Sprintf("warm-%d", i),
			host,
			baseTS-int64(count-i),
			int32(500+i),
			4,
			"svchost.exe",
			`C:\Windows\System32\svchost.exe`,
			`C:\Windows\System32\svchost.exe -k netsvcs`,
			`C:\Windows\System32\services.exe`,
			`C:\Windows\System32\services.exe`,
			`NT AUTHORITY\SYSTEM`,
			benignSHA256,
		))
	}
	return out
}

// BenignEnterpriseScenarios returns 20 realistic enterprise activities that
// often cause false positives in naive signature or uncontextualized EDR engines.
func BenignEnterpriseScenarios() []Scenario {
	ts := testBaseUnix
	return []Scenario{
		{
			ID:        "BEN-01",
			Name:      "Consola CMD interactiva abierta desde Windows Explorer",
			Tactic:    "benign-admin",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-01", "WS-01", ts, 3100, 1200, "cmd.exe",
					`C:\Windows\System32\cmd.exe`, `C:\Windows\System32\cmd.exe`,
					`C:\Windows\explorer.exe`, `C:\Windows\explorer.exe`, `CORP\alice`, benignSHA256),
			},
		},
		{
			ID:        "BEN-02",
			Name:      "Consola PowerShell interactiva abierta desde el menu Inicio",
			Tactic:    "benign-admin",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-02", "WS-01", ts, 3110, 1200, "powershell.exe",
					`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
					`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
					`C:\Windows\explorer.exe`, `C:\Windows\explorer.exe`, `CORP\alice`, benignSHA256),
			},
		},
		{
			ID:        "BEN-03",
			Name:      "Panel de control rundll32 shell32 invocado por Explorer",
			Tactic:    "benign-os",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-03", "WS-01", ts, 3120, 1200, "rundll32.exe",
					`C:\Windows\System32\rundll32.exe`,
					`C:\Windows\System32\rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL desk.cpl`,
					`C:\Windows\explorer.exe`, `C:\Windows\explorer.exe`, `CORP\alice`, benignSHA256),
			},
		},
		{
			ID:        "BEN-04",
			Name:      "Integracion de terminal de VS Code con ExecutionPolicy Bypass",
			Tactic:    "benign-dev",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-04", "WS-DEV", ts, 3200, 2100, "powershell.exe",
					`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
					`powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Microsoft VS Code\resources\app\out\vs\workbench\contrib\terminal\shellIntegration.ps1"`,
					`C:\Program Files\Microsoft VS Code\Code.exe`,
					`C:\Program Files\Microsoft VS Code\Code.exe`, `CORP\dev`, benignSHA256),
			},
		},
		{
			ID:        "BEN-05",
			Name:      "ScriptBlock PowerShell legitimo decodificando certificado publico",
			Tactic:    "benign-dev",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-05", "WS-DEV", ts, 3210, 2100, "powershell_scriptblock",
					`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
					`$certBytes = [System.Convert]::FromBase64String($publicPemText); Write-Output $certBytes.Length`,
					"", "", `CORP\dev`, ""),
			},
		},
		{
			ID:        "BEN-06",
			Name:      "Consulta local de inventario de sistema operativo con WMIC",
			Tactic:    "benign-admin",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-06", "WS-01", ts, 3300, 1800, "wmic.exe",
					`C:\Windows\System32\wbem\WMIC.exe`,
					`wmic.exe os get Caption,Version,BuildNumber /value`,
					`C:\Program Files\MonitoringAgent\agent.exe`,
					`C:\Program Files\MonitoringAgent\agent.exe`, `NT AUTHORITY\SYSTEM`, benignSHA256),
			},
		},
		{
			ID:        "BEN-07",
			Name:      "Proceso auxiliar Chrome Crashpad con flag --enable-crash-dumping",
			Tactic:    "benign-app",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-07", "WS-01", ts, 3400, 3390, "chrome.exe",
					`C:\Program Files\Google\Chrome\Application\chrome.exe`,
					`"C:\Program Files\Google\Chrome\Application\chrome.exe" --type=crashpad-handler --enable-crash-dumping`,
					`C:\Program Files\Google\Chrome\Application\chrome.exe`,
					`C:\Program Files\Google\Chrome\Application\chrome.exe`, `CORP\alice`, benignSHA256),
			},
		},
		{
			ID:        "BEN-08",
			Name:      "Copia de seguridad PostgreSQL pg_dump hacia carpeta de backups",
			Tactic:    "benign-db",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-08", "DB-01", ts, 3500, 900, "pg_dump.exe",
					`C:\Program Files\PostgreSQL\16\bin\pg_dump.exe`,
					`"C:\Program Files\PostgreSQL\16\bin\pg_dump.exe" --file=D:\Backups\dumping_nightly_erp.sql erp`,
					`C:\Windows\System32\svchost.exe`,
					`C:\Windows\System32\svchost.exe`, `NT AUTHORITY\NETWORK SERVICE`, benignSHA256),
			},
		},
		{
			ID:        "BEN-09",
			Name:      "Proceso auxiliar del sistema Windows efsui.exe lanzado por lsass.exe",
			Tactic:    "benign-os",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-09", "WS-01", ts, 3600, 680, "efsui.exe",
					`C:\Windows\System32\efsui.exe`,
					`C:\Windows\System32\efsui.exe`,
					`C:\Windows\System32\lsass.exe`,
					`C:\Windows\System32\lsass.exe`, `CORP\alice`, benignSHA256),
			},
		},
		{
			ID:        "BEN-10",
			Name:      "Comando whoami aislado mientras navegador independiente navega por HTTPS",
			Tactic:    "benign-correlation",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-10a", "WS-DEV", ts, 4100, 4000, "whoami.exe",
					`C:\Windows\System32\whoami.exe`, `whoami.exe`,
					`C:\Program Files\PowerShell\7\pwsh.exe`, `C:\Program Files\PowerShell\7\pwsh.exe`, `CORP\dev`, benignSHA256),
				makeNetEvent("ben-10b", "WS-DEV", ts+10, 1820,
					`C:\Program Files\Google\Chrome\Application\chrome.exe`, "TCP",
					"10.10.1.25", 52340, "142.250.184.14", 443, "ESTABLISHED"),
			},
		},
		{
			ID:        "BEN-11",
			Name:      "Chrome NativeMessaging lanza gestor de contrasenas local y Teams conecta por 443",
			Tactic:    "benign-correlation",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-11a", "WS-01", ts, 5200, 1820, "cmd.exe",
					`C:\Windows\System32\cmd.exe`,
					`C:\Windows\System32\cmd.exe /d /s /c "C:\Program Files\1Password\app\8\1Password-BrowserSupport.exe"`,
					`C:\Program Files\Google\Chrome\Application\chrome.exe`,
					`C:\Program Files\Google\Chrome\Application\chrome.exe`, `CORP\alice`, benignSHA256),
				makeNetEvent("ben-11b", "WS-01", ts+8, 2900,
					`C:\Program Files\WindowsApps\MSTeams\ms-teams.exe`, "TCP",
					"10.10.1.25", 52400, "52.114.128.10", 443, "ESTABLISHED"),
			},
		},
		{
			ID:        "BEN-12",
			Name:      "Microsoft Word sincronizando documento con nube Office 365 por puerto 443",
			Tactic:    "benign-office",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeNetEvent("ben-12", "WS-01", ts, 6100,
					`C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, "TCP",
					"10.10.1.25", 52500, "52.96.165.130", 443, "ESTABLISHED"),
			},
		},
		{
			ID:        "BEN-13",
			Name:      "Microsoft Outlook abriendo componente EdgeWebView2 tras fase de aprendizaje UEBA",
			Tactic:    "benign-office",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Warmup:    warmupNormalHostEvents("WS-01", ts, 55),
			Events: []*pb.Event{
				makeProcEvent("ben-13", "WS-01", ts+5, 6200, 6150, "msedgewebview2.exe",
					`C:\Program Files (x86)\Microsoft\EdgeWebView\Application\120.0.2210.91\msedgewebview2.exe`,
					`"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\120.0.2210.91\msedgewebview2.exe" --embedded-browser-webview=1`,
					`C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE`,
					`C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE`, `CORP\alice`, benignSHA256),
			},
		},
		{
			ID:        "BEN-14",
			Name:      "Compilacion dinamica .NET csc.exe invocada por servicio IIS w3wp.exe",
			Tactic:    "benign-server",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-14", "APP-01", ts, 6300, 2400, "csc.exe",
					`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`,
					`"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig /fullpaths @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\app.cmdline"`,
					`C:\Windows\System32\inetsrv\w3wp.exe`,
					`C:\Windows\System32\inetsrv\w3wp.exe`, `IIS APPPOOL\DefaultAppPool`, benignSHA256),
			},
		},
		{
			ID:        "BEN-15",
			Name:      "Proceso de consola conhost.exe iniciado por servicio svchost.exe",
			Tactic:    "benign-os",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-15", "WS-01", ts, 6400, 880, "conhost.exe",
					`C:\Windows\System32\conhost.exe`,
					`\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1`,
					`C:\Windows\System32\svchost.exe`,
					`C:\Windows\System32\svchost.exe`, `NT AUTHORITY\SYSTEM`, benignSHA256),
			},
		},
		{
			ID:        "BEN-16",
			Name:      "Flujo habitual de desarrollo Git, NodeJS node_modules y Go",
			Tactic:    "benign-dev",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-16a", "WS-DEV", ts, 6501, 4000, "git.exe",
					`C:\Program Files\Git\cmd\git.exe`, `git.exe status --short`,
					`C:\Program Files\PowerShell\7\pwsh.exe`, `C:\Program Files\PowerShell\7\pwsh.exe`, `CORP\dev`, benignSHA256),
				makeProcEvent("ben-16b", "WS-DEV", ts+1, 6502, 4000, "node.exe",
					`C:\Program Files\nodejs\node.exe`, `node.exe C:\work\ui\node_modules\next\dist\bin\next build`,
					`C:\Program Files\PowerShell\7\pwsh.exe`, `C:\Program Files\PowerShell\7\pwsh.exe`, `CORP\dev`, benignSHA256),
				makeProcEvent("ben-16c", "WS-DEV", ts+2, 6503, 4000, "go.exe",
					`C:\Program Files\Go\bin\go.exe`, `go.exe test ./...`,
					`C:\Program Files\PowerShell\7\pwsh.exe`, `C:\Program Files\PowerShell\7\pwsh.exe`, `CORP\dev`, benignSHA256),
			},
		},
		{
			ID:        "BEN-17",
			Name:      "Navegacion web corporativa normal DNS y HTTPS hacia GitHub",
			Tactic:    "benign-net",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeNetEvent("ben-17a", "WS-DEV", ts, 1820,
					`C:\Program Files\Google\Chrome\Application\chrome.exe`, "dns",
					"", 0, "github.com", 0, "QUERY"),
				makeNetEvent("ben-17b", "WS-DEV", ts+1, 1820,
					`C:\Program Files\Google\Chrome\Application\chrome.exe`, "TCP",
					"10.10.1.25", 52800, "140.82.121.4", 443, "ESTABLISHED"),
			},
		},
		{
			ID:        "BEN-18",
			Name:      "Diagnostico administrativo de solo lectura vssadmin list y bcdedit enum",
			Tactic:    "benign-admin",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-18a", "SRV-01", ts, 6601, 4000, "vssadmin.exe",
					`C:\Windows\System32\vssadmin.exe`, `vssadmin.exe list shadows`,
					`C:\Program Files\PowerShell\7\pwsh.exe`, `C:\Program Files\PowerShell\7\pwsh.exe`, `CORP\admin`, benignSHA256),
				makeProcEvent("ben-18b", "SRV-01", ts+1, 6602, 4000, "bcdedit.exe",
					`C:\Windows\System32\bcdedit.exe`, `bcdedit.exe /enum ACTIVE`,
					`C:\Program Files\PowerShell\7\pwsh.exe`, `C:\Program Files\PowerShell\7\pwsh.exe`, `CORP\admin`, benignSHA256),
			},
		},
		{
			ID:        "BEN-19",
			Name:      "Tarea programada Linux de inventario dpkg-query bajo cron",
			Tactic:    "benign-linux",
			Technique: "none",
			AgentOS:   "linux",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-19", "LNX-01", ts, 7100, 910, "dpkg-query",
					"/usr/bin/dpkg-query", "/usr/bin/dpkg-query -W -f=${Package}\\t${Version}\\n",
					"/usr/sbin/cron", "/usr/sbin/cron", "root", benignSHA256),
			},
		},
		{
			ID:        "BEN-20",
			Name:      "Script administrativo aprobado con exclusion acotada por hash, host y caducidad",
			Tactic:    "benign-exclusion",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Setup: func(rm *response.ResponseManager) {
				exp := time.Now().Add(24 * time.Hour)
				_ = rm.AddToAllowlist(response.AllowlistEntry{
					EntryID:     "excl-it-rotate",
					EntryType:   "file_hash",
					Value:       adminSHA256,
					Description: "CHG-2041: Script firmado de rotacion nocturna de logs en SRV-LOG-01",
					AddedBy:     "secops@corp.example",
					AddedAt:     time.Now(),
					ExpiresAt:   &exp,
					Enabled:     true,
					HostID:      "SRV-LOG-01",
					ProcessName: "powershell.exe",
				})
			},
			Events: []*pb.Event{
				makeProcEvent("ben-20", "SRV-LOG-01", ts, 7200, 880, "powershell.exe",
					`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
					`powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\AdminScripts\Rotate-AppLogs.ps1`,
					`C:\Windows\System32\svchost.exe`, `C:\Windows\System32\svchost.exe`, `NT AUTHORITY\SYSTEM`, adminSHA256),
			},
		},
		{
			ID:        "BEN-21",
			Name:      "Navegador Chrome accediendo legitimamente a su propio almacén Login Data",
			Tactic:    "benign-browser",
			Technique: "none",
			AgentOS:   "windows",
			Malicious: false,
			Events: []*pb.Event{
				makeProcEvent("ben-21", "WS-01", ts, 7300, 4100, "chrome.exe",
					`C:\Program Files\Google\Chrome\Application\chrome.exe`,
					`"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory="Default" --restore-last-session "C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"`,
					`C:\Windows\explorer.exe`, `C:\Windows\explorer.exe`, `CORP\alice`, benignSHA256),
			},
		},
	}
}
