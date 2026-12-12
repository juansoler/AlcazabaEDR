package detection

// builtinSigmaRules are the rules that ship with the server. They are written
// in the same shape as the Sigma files on disk so that both go through the
// same evaluation path.
func builtinSigmaRules() []SigmaRule {
	return []SigmaRule{
		// EDR-001 to EDR-005 (existing rules)
		{
			ID:          "edr-001",
			Title:       "Suspicious Process Creation",
			Description: "Detects creation of suspicious processes with common attack patterns",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/01",
			Modified:    "2024/01/01",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_image": []string{
						"*\\powershell.exe*",
						"*\\cmd.exe*",
						"*\\wscript.exe*",
						"*\\cscript.exe*",
						"*\\rundll32.exe*",
					},
					// The arguments are looked for inside the command line.
					// As keyword patterns ("-enc *") they would have to match
					// the whole command line and the rule could never fire.
					"suspicious_args": map[string]interface{}{
						"CommandLine|contains": []string{
							" -enc ", " -encodedcommand ", " -nop", "bypass", "downloadstring",
						},
					},
				},
				Condition: "suspicious_image and suspicious_args",
			},
			Tags: []string{"attack.execution", "attack.t1059.001"},
		},
		// New detection rules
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
			Modified:    "2024/11/29",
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
					"filter_legit_lsass": map[string]interface{}{
						"Image|endswith": `\Windows\System32\lsass.exe`,
						"ParentImage": []string{
							`*\Windows\System32\wininit.exe`,
							`wininit.exe`,
						},
					},
				},
				Condition: "credential_tools and not filter_known_cred and not filter_legit_lsass",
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
					"lateral_movement_args": []string{
						"*process*call*",
						"*shadow*copy*",
						"*create*",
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
						"*adobe*",
						"*google*",
						"*office*",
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
						"*.dns*.com",
						"*.dns*.net",
						"*.dns*.org",
						"*dns*tunnel*",
						"*exfil*",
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
						"*winhttp*",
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
						"*[Ref].Assembly.GetType*",
						"*SecurityException*",
						"*s%AmsiScanBuffer*",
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
						"*Opera*",
						"*Browser*",
					},
					"credential_files": []string{
						"*Login*",
						"*Key4*",
						"*Key3*",
						"*WebData*",
						"*cookies*",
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
						"cscript.exe",
						"rundll32.exe",
						"mshta.exe",
						"regsvr32.exe",
					},
				},
				Condition: "explorer_parent and suspicious_children",
			},
			Tags: []string{"attack.execution", "attack.t1059"},
		},
		{
			ID:          "edr-015",
			Title:       "High Frequency File Deletion",
			Description: "Detects destructive file, shadow copy, or backup deletion indicating potential data destruction",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2026/12/10",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection_vssadmin": map[string]interface{}{
						"Image|endswith":       `\vssadmin.exe`,
						"CommandLine|contains": []string{"delete shadows", "resize shadowstorage"},
					},
					"selection_wbadmin": map[string]interface{}{
						"Image|endswith":       `\wbadmin.exe`,
						"CommandLine|contains": []string{"delete catalog", "delete systemstatebackup", "delete backup"},
					},
					"selection_wmic_shadow": map[string]interface{}{
						"Image|endswith":           `\wmic.exe`,
						"CommandLine|contains|all": []string{"shadowcopy", "delete"},
					},
					"selection_cipher": map[string]interface{}{
						"Image|endswith":       `\cipher.exe`,
						"CommandLine|contains": []string{"/w:", "-w:"},
					},
					"selection_sdelete": map[string]interface{}{
						"Image|endswith": []string{`\sdelete.exe`, `\sdelete64.exe`},
					},
					"selection_bcdedit": map[string]interface{}{
						"Image|endswith":           `\bcdedit.exe`,
						"CommandLine|contains|all": []string{"recoveryenabled", "no"},
					},
				},
				Condition: "1 of selection_*",
			},
			Tags: []string{"attack.impact", "attack.t1485", "attack.t1490"},
		},
		{
			ID:          "edr-016",
			Title:       "Suspicious DNS Query or Tunneling Domain",
			Description: "Detects DNS queries to high-risk dynamic DNS, ngrok/tunneling, or paste/C2 domains",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2026/01/01",
			Modified:    "2026/01/01",
			Log: SigmaLog{
				Category: "dns_query",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection": map[string]interface{}{
						"QueryName|endswith": []string{
							".ngrok.io",
							".ngrok-free.app",
							".trycloudflare.com",
							".interactsh.com",
							".oastify.com",
							".burpcollaborator.net",
						},
					},
				},
				Condition: "selection",
			},
			Tags: []string{"attack.command_and_control", "attack.t1071.004"},
		},
		{
			ID:          "edr-017",
			Title:       "Registry Persistence or Defense Evasion Modification",
			Description: "Detects modification of Windows Run keys, Image File Execution Options, or Defender policies",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2026/01/01",
			Modified:    "2026/01/01",
			Log: SigmaLog{
				Category: "registry_event",
				Product:  "windows",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection": map[string]interface{}{
						"TargetObject|contains": []string{
							`\CurrentVersion\Run`,
							`\Image File Execution Options\`,
							`\Windows Defender\`,
							`\AppInit_DLLs`,
						},
					},
				},
				Condition: "selection",
			},
			Tags: []string{"attack.persistence", "attack.t1547.001"},
		},
		{
			ID:          "edr-018",
			Title:       "PowerShell ScriptBlock AMSI Bypass or Obfuscation",
			Description: "Detects PowerShell ScriptBlock (Event 4104) containing AMSI bypass or reflective loader patterns",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2026/01/01",
			Modified:    "2026/01/01",
			Log: SigmaLog{
				Category: "ps_script",
				Product:  "windows",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection": map[string]interface{}{
						"ScriptBlockText|contains": []string{
							"AmsiUtils",
							"amsiInitFailed",
							"VirtualAlloc",
							"FromBase64String",
						},
					},
				},
				Condition: "selection",
			},
			Tags: []string{"attack.defense_evasion", "attack.t1059.001"},
		},
	}
}
