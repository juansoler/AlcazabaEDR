package validation

import (
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

const sampleTestSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// MaliciousBehaviorScenarios returns 24 synthetic telemetry test cases spanning
// all 12 MITRE ATT&CK Enterprise tactics. None contain executable payloads.
func MaliciousBehaviorScenarios() []Scenario {
	out := make([]Scenario, 0, 24)
	out = append(out, scenariosTacticsPartA()...)
	out = append(out, scenariosTacticsPartB()...)
	return out
}

// DefaultValidationCorpus combines all 24 positive and 20 negative scenarios.
func DefaultValidationCorpus() []Scenario {
	all := make([]Scenario, 0, 44)
	all = append(all, MaliciousBehaviorScenarios()...)
	all = append(all, BenignEnterpriseScenarios()...)
	return all
}

func scenariosTacticsPartA() []Scenario {
	ts := testBaseUnix
	emailEnc, _ := common.EncodeEmailPayload(common.EmailAnalysisResult{
		FilePath:    `C:\Users\alice\Downloads\urgente_factura.eml`,
		From:        "soporte@paypa1-security-verify.invalid",
		ReplyTo:     "collector@drop-mail.invalid",
		Subject:     "Urgente: verificacion de cuenta bloqueada",
		SPFStatus:   "fail",
		DMARCStatus: "fail",
		Verdict:     "malicious",
		Severity:    "critical",
		RiskScore:   92,
		Reasons:     []string{"SPF/DMARC fallidos", "Adjunto ejecutable con doble extension"},
		Attachments: []common.AttachmentFinding{
			{
				Filename:  "Factura_2026.pdf.exe",
				SHA256:    sampleTestSHA,
				RiskScore: 95,
				Reasons:   []string{"Doble extension ejecutable"},
			},
		},
	})

	return []Scenario{
		{
			ID:        "ATK-01",
			Name:      "Correo de spearphishing con suplantacion SPF/DMARC y adjunto doble extension",
			Tactic:    "initial-access",
			Technique: "T1566.001",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeHashEvent("atk-01", "WS-01", ts, 0,
					`C:\Users\alice\Downloads\urgente_factura.eml`, emailEnc, sampleTestSHA, 40960),
			},
		},
		{
			ID:        "ATK-02",
			Name:      "Cadena documento Office lanzando interprete con conexion saliente externa",
			Tactic:    "initial-access",
			Technique: "T1566.001",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeProcEvent("atk-02a", "WS-01", ts, 8100, 6100, "powershell.exe",
					`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
					`powershell.exe -NoP -W Hidden`,
					`C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`,
					`C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, `CORP\alice`, sampleTestSHA),
				makeNetEvent("atk-02b", "WS-01", ts+5, 8100,
					`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "TCP",
					"10.10.1.25", 53100, "198.51.100.42", 8443, "ESTABLISHED"),
			},
		},
		{
			ID:        "ATK-03",
			Name:      "Ejecucion PowerShell oculta con comando ofuscado codificado",
			Tactic:    "execution",
			Technique: "T1059.001",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeProcEvent("atk-03", "WS-01", ts, 8120, 4200, "powershell.exe",
					`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
					`powershell.exe -nop -w hidden -enc VABFAFMAVABfAFAAQQBZAEwATwBBAEQA`,
					`C:\Windows\System32\cmd.exe`, `C:\Windows\System32\cmd.exe`, `CORP\alice`, sampleTestSHA),
			},
		},
		{
			ID:        "ATK-04",
			Name:      "Secuencia de archivo recien descargado y ejecutado inmediatamente",
			Tactic:    "execution",
			Technique: "T1204.002",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeHashEvent("atk-04a", "WS-01", ts, 1820,
					`C:\Users\alice\Downloads\installer_patch.exe`, "chrome.exe", sampleTestSHA, 184320),
				makeProcEvent("atk-04b", "WS-01", ts+12, 8140, 1200, "installer_patch.exe",
					`C:\Users\alice\Downloads\installer_patch.exe`,
					`C:\Users\alice\Downloads\installer_patch.exe /quiet`,
					`C:\Windows\explorer.exe`, `C:\Windows\explorer.exe`, `CORP\alice`, sampleTestSHA),
			},
		},
		{
			ID:        "ATK-05",
			Name:      "ScriptBlock PowerShell manipulando AmsiUtils amsiInitFailed en memoria",
			Tactic:    "defense-evasion",
			Technique: "T1562.001",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeProcEvent("atk-05", "WS-01", ts, 8150, 4200, "powershell_scriptblock",
					`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
					`# synthetic telemetry marker: AmsiUtils amsiInitFailed reflection check`,
					"", "", `CORP\alice`, ""),
			},
		},
		{
			ID:        "ATK-06",
			Name:      "Persistencia en clave de registro CurrentVersion Run",
			Tactic:    "persistence",
			Technique: "T1547.001",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeHashEvent("atk-06", "WS-01", ts, 8200,
					`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SysUpdater`,
					`reg:set|high|C:\Users\alice\AppData\Roaming\sysupd.exe`, "", 0),
			},
		},
		{
			ID:        "ATK-07",
			Name:      "Creacion de tarea programada ejecutando binario desde carpeta publica",
			Tactic:    "persistence",
			Technique: "T1053.005",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeProcEvent("atk-07", "WS-01", ts, 8210, 4200, "schtasks.exe",
					`C:\Windows\System32\schtasks.exe`,
					`schtasks.exe /create /sc minute /mo 15 /tn "WinCoreSync" /tr "C:\Users\Public\sync_agent.exe" /f`,
					`C:\Windows\System32\cmd.exe`, `C:\Windows\System32\cmd.exe`, `CORP\alice`, benignSHA256),
			},
		},
		{
			ID:        "ATK-08",
			Name:      "Creacion de servicio Windows apuntando a ruta escribible por usuario",
			Tactic:    "persistence",
			Technique: "T1543.003",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeProcEvent("atk-08", "SRV-01", ts, 8220, 4200, "sc.exe",
					`C:\Windows\System32\sc.exe`,
					`sc.exe create WinHealthSvc binPath= "C:\Users\Public\svc_host.exe" start= auto`,
					`C:\Windows\System32\cmd.exe`, `C:\Windows\System32\cmd.exe`, `CORP\admin`, benignSHA256),
			},
		},
		{
			ID:        "ATK-09",
			Name:      "Modificacion de integridad FIM sobre /etc/ld.so.preload en Linux",
			Tactic:    "persistence",
			Technique: "T1574.006",
			AgentOS:   "linux",
			Malicious: true,
			Events: []*pb.Event{
				makeHashEvent("atk-09", "LNX-01", ts, 0,
					"/etc/ld.so.preload", "fim:modified|critical|001122334455", sampleTestSHA, 64),
			},
		},
		{
			ID:        "ATK-10",
			Name:      "Escalado de privilegios UAC mediante fodhelper lanzando interprete hijo",
			Tactic:    "privilege-escalation",
			Technique: "T1548.002",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeProcEvent("atk-10", "WS-01", ts, 8300, 8290, "cmd.exe",
					`C:\Windows\System32\cmd.exe`,
					`cmd.exe /c C:\Users\Public\task.bat`,
					`C:\Windows\System32\fodhelper.exe`,
					`C:\Windows\System32\fodhelper.exe`, `CORP\alice`, benignSHA256),
			},
		},
		{
			ID:        "ATK-11",
			Name:      "Asignacion de bit SUID sobre binario en directorio temporal Linux",
			Tactic:    "privilege-escalation",
			Technique: "T1548.001",
			AgentOS:   "linux",
			Malicious: true,
			Events: []*pb.Event{
				makeProcEvent("atk-11", "LNX-01", ts, 8310, 8305, "chmod",
					"/usr/bin/chmod", "chmod u+s /tmp/local_helper",
					"/bin/bash", "/bin/bash", "root", benignSHA256),
			},
		},
		{
			ID:        "ATK-12",
			Name:      "Suplantacion de binario del sistema svch0st.exe en carpeta Temp",
			Tactic:    "defense-evasion",
			Technique: "T1036.005",
			AgentOS:   "windows",
			Malicious: true,
			Events: []*pb.Event{
				makeProcEvent("atk-12", "WS-01", ts, 8400, 4200, "svch0st.exe",
					`C:\Temp\svch0st.exe`, `C:\Temp\svch0st.exe -k netsvcs`,
					`C:\Windows\System32\cmd.exe`, `C:\Windows\System32\cmd.exe`, `CORP\alice`, sampleTestSHA),
			},
		},
	}
}
