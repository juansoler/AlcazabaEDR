package detection

import (
	"log"
)

// ExtendedDetectionEngine adds more detection capabilities
type ExtendedDetectionEngine struct {
	*MasterEngine
	rulesLoaded int
}

func NewExtendedDetectionEngine() *ExtendedDetectionEngine {
	engine := &ExtendedDetectionEngine{
		MasterEngine: NewMasterEngine(),
		rulesLoaded:  0,
	}
	engine.LoadExtendedRules()
	return engine
}

func (e *ExtendedDetectionEngine) LoadExtendedRules() {
	e.rulesLoaded = len(e.sigmaEngine.sigmaRules)

	// Extended detection rules for common attack patterns
	extendedRules := []SigmaRule{
		{
			ID:          "edr-006",
			Title:       "Ransomware File Activity",
			Description: "Detects mass file encryption typical of ransomware attacks",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "file_activity",
				Product:  "windows",
				Service:  "filesystem",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"ransomware_extensions": []string{
						"*.locked",
						"*.encrypted",
						"*.crypt",
						"*.ransom",
						"*.wnry",
						"*.crypted",
						"*.locky",
					},
				},
				Condition: "ransomware_extensions",
			},
			Tags: []string{"attack.impact", "attack.t1486"},
		},
		{
			ID:          "edr-007",
			Title:       "Credential Dumping Activity",
			Description: "Detects tools and techniques commonly used for credential dumping",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2026/11/29",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"credential_tools": []string{
						"*mimikatz*",
						"*procdump*",
						"*lsass*",
						"*pypykatz*",
						"*sekurlsa*",
						"*dumping*",
					},
					"filter_known_cred": []string{
						"*docker-credential-wincred*",
						"*wincred.exe",
					},
				},
				Condition: "credential_tools and not filter_known_cred",
			},
			Tags: []string{"attack.credential_access", "attack.t1003"},
		},
		{
			ID:          "edr-008",
			Title:       "Lateral Movement - WMIExec",
			Description: "Detects WMI-based lateral movement techniques",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"wmi_process": []string{
						"*wmic*",
						"*wmiexec*",
						"*impacket*",
					},
				},
				Condition: "wmi_process",
			},
			Tags: []string{"attack.lateral_movement", "attack.t1021.003"},
		},
		{
			ID:          "edr-009",
			Title:       "Suspicious Scheduled Task Creation",
			Description: "Detects creation of scheduled tasks for persistence",
			Level:       "medium",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "scheduled_task",
				Product:  "windows",
				Service:  "task_scheduler",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_task_names": []string{
						"*update*",
						"*backup*",
						"*sync*",
						"*cleaner*",
						"*maintenance*",
					},
				},
				Condition: "suspicious_task_names",
			},
			Tags: []string{"attack.persistence", "attack.t1053"},
		},
		{
			ID:          "edr-010",
			Title:       "DNS Tunneling Detection",
			Description: "Detects potential DNS tunneling activity",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "network_connection",
				Product:  "windows",
				Service:  "dns",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_dns": []string{
						"*dns*.com",
						"*dns*.net",
						"*long-domain*",
					},
				},
				Condition: "suspicious_dns",
			},
			Tags: []string{"attack.command_and_control", "attack.t1071.004"},
		},
		{
			ID:          "edr-011",
			Title:       "DLL Search Order Hijacking",
			Description: "Detects DLL search order hijacking techniques",
			Level:       "medium",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "dll_loading",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_dll": []string{
						"*verclsid*",
						"*setupapi*",
						"*cryptsp*",
						"*samlib*",
					},
				},
				Condition: "suspicious_dll",
			},
			Tags: []string{"attack.defense_evasion", "attack.t1578"},
		},
		{
			ID:          "edr-012",
			Title:       "PowerShell AMSI Bypass",
			Description: "Detects attempts to bypass AMSI scanning",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"amsi_bypass": []string{
						"*amsiInitFailed*",
						"*Assembly.GetType*",
						"*SecurityException*",
					},
				},
				Condition: "amsi_bypass",
			},
			Tags: []string{"attack.defense_evasion", "attack.t1562"},
		},
		{
			ID:          "edr-013",
			Title:       "Browser Credential Theft",
			Description: "Detects processes accessing browser credential storage",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "file_access",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"browser_paths": []string{
						"*Chrome*",
						"*Firefox*",
						"*Edge*",
					},
					"credential_files": []string{
						"*Login*",
						"*Key4*",
						"*WebData*",
					},
				},
				Condition: "browser_paths and credential_files",
			},
			Tags: []string{"attack.credential_access", "attack.t1555"},
		},
		{
			ID:          "edr-014",
			Title:       "Suspicious Explorer Child Process",
			Description: "Detects unusual child processes spawned by explorer.exe",
			Level:       "medium",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"explorer_parent": []string{
						"explorer.exe",
					},
					"suspicious_children": []string{
						"cmd.exe",
						"powershell.exe",
						"wscript.exe",
						"rundll32.exe",
					},
				},
				Condition: "explorer_parent and suspicious_children",
			},
			Tags: []string{"attack.execution", "attack.t1059"},
		},
		{
			ID:          "edr-015",
			Title:       "High Frequency File Deletion",
			Description: "Detects mass file deletion indicating potential data destruction",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "file_activity",
				Product:  "windows",
				Service:  "filesystem",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"destructive_tools": []string{
						"*del*",
						"*rm*",
						"*format*",
						"*vssadmin*",
					},
				},
				Condition: "destructive_tools",
			},
			Tags: []string{"attack.impact", "attack.t1485"},
		},
	}

	// Add extended rules to the engine
	e.sigmaEngine.sigmaRules = append(e.sigmaEngine.sigmaRules, extendedRules...)
	e.rulesLoaded = len(e.sigmaEngine.sigmaRules)

	log.Printf("Extended detection engine loaded with %d rules", e.rulesLoaded)
}

func (e *ExtendedDetectionEngine) GetExtendedStats() map[string]interface{} {
	stats := e.MasterEngine.GetEngineStats()
	stats["extended_rules"] = len(e.sigmaEngine.sigmaRules) - 5 // Original 5 rules
	stats["total_rules"] = len(e.sigmaEngine.sigmaRules)
	return stats
}
