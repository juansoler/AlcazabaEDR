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
			Description: "Detects execution of script interpreters with encoded, hidden, download-cradle, or untrusted-path bypass arguments",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/01",
			Modified:    "2026/12/23",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_image": map[string]interface{}{
						"Image|endswith": []string{
							`\powershell.exe`,
							`\pwsh.exe`,
							`\cmd.exe`,
							`\wscript.exe`,
							`\cscript.exe`,
							`\mshta.exe`,
						},
					},
					"high_risk_args": map[string]interface{}{
						"CommandLine|contains": []string{
							" -enc ", " /enc ", " -encodedcommand ", " /encodedcommand ",
							"downloadstring", "downloadfile", "invoke-expression", "iex(",
							"frombase64string", "-w hidden", "/w hidden", "-windowstyle hidden", "/windowstyle hidden",
						},
					},
					"bypass_untrusted_path": map[string]interface{}{
						"CommandLine|contains": []string{
							`-executionpolicy bypass`, `-ep bypass`, `/ep bypass`,
						},
					},
					"untrusted_script_loc": map[string]interface{}{
						"CommandLine|contains": []string{
							`\temp\`, `\tmp\`, `\users\public\`, `\downloads\`, `\appdata\`, `http://`, `https://`,
						},
					},
				},
				Condition: "suspicious_image and (high_risk_args or (bypass_untrusted_path and untrusted_script_loc))",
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
			Description: "Detects credential dumping tools, LSASS memory dumps, and masqueraded LSASS execution",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2026/12/23",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection_tools": map[string]interface{}{
						"CommandLine|contains": []string{
							"mimikatz",
							"pypykatz",
							"sekurlsa",
							"lsadump",
							"nanodump",
							"dumpert",
							"safetykatz",
							"kekeo",
						},
					},
					"selection_tool_images": map[string]interface{}{
						"Image|endswith": []string{
							`\mimikatz.exe`,
							`\pypykatz.exe`,
							`\nanodump.exe`,
							`\dumpert.exe`,
							`\lazagne.exe`,
							`\pwdump.exe`,
							`\gsecdump.exe`,
						},
					},
					"selection_procdump_lsass": map[string]interface{}{
						"CommandLine|contains|all": []string{"-ma", "lsass"},
					},
					"selection_comsvcs_dump": map[string]interface{}{
						"CommandLine|contains|all": []string{"comsvcs", "minidump"},
					},
					"selection_lsass_image": map[string]interface{}{
						"Image|endswith": `\lsass.exe`,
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
				Condition: "(1 of selection_*) and not filter_known_cred and not filter_legit_lsass",
			},
			Tags: []string{"attack.credential_access", "attack.t1003"},
		},
		{
			ID:          "edr-008",
			Title:       "Lateral Movement - WMIExec",
			Description: "Detects WMI-based remote process creation and WmiPrvSE spawning command interpreters",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2026/12/23",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"wmi_process": map[string]interface{}{
						"Image|endswith": `\wmic.exe`,
					},
					"lateral_movement_args": map[string]interface{}{
						"CommandLine|contains|all": []string{"process", "call", "create"},
					},
					"wmiexec_tools": map[string]interface{}{
						"CommandLine|contains": []string{"wmiexec", "impacket"},
					},
					"wmiprvse_spawn": map[string]interface{}{
						"ParentImage|endswith": `\wmiprvse.exe`,
						"Image|endswith": []string{
							`\cmd.exe`, `\powershell.exe`, `\pwsh.exe`, `\mshta.exe`, `\rundll32.exe`,
						},
					},
				},
				Condition: "(wmi_process and lateral_movement_args) or wmiexec_tools or wmiprvse_spawn",
			},
			Tags: []string{"attack.lateral_movement", "attack.t1021.003", "attack.t1047"},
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
			Tags: []string{"attack.persistence", "attack.t1053", "attack.t1053.005"},
		},
		{
			ID:          "edr-010",
			Title:       "DNS Tunneling Detection",
			Description: "Detects DNS queries exhibiting known DNS tunneling tool domains",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2026/12/23",
			Log: SigmaLog{
				Category: "dns_query",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_dns": map[string]interface{}{
						"QueryName|contains": []string{
							".dnscat.",
							".iodine.",
							".dns2tcp.",
							"dnstunnel.",
						},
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
			Tags: []string{"attack.defense_evasion", "attack.persistence", "attack.privilege_escalation", "attack.t1574.001"},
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
					"script_host": map[string]interface{}{
						"Image|endswith": []string{
							`\powershell.exe`,
							`\pwsh.exe`,
							`\wscript.exe`,
							`\cscript.exe`,
							`\mshta.exe`,
						},
					},
					"amsi_bypass": map[string]interface{}{
						"CommandLine|contains": []string{
							"amsiInitFailed",
							"[Ref].Assembly.GetType",
							"s%AmsiScanBuffer",
							"AmsiUtils",
						},
					},
				},
				Condition: "script_host and amsi_bypass",
			},
			Tags: []string{"attack.defense_evasion", "attack.t1562.001"},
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
			Tags: []string{"attack.credential_access", "attack.t1555", "attack.t1555.003"},
		},
		{
			ID:          "edr-014",
			Title:       "Suspicious Explorer Proxy or Obfuscated Child Process",
			Description: "Detects explorer.exe spawning high-risk LOLBin execution proxies or obfuscated/temp scripts, excluding ordinary interactive consoles",
			Level:       "medium",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2026/12/23",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"explorer_parent": map[string]interface{}{
						"ParentImage|endswith": `\explorer.exe`,
					},
					"high_risk_proxy": map[string]interface{}{
						"Image|endswith": `\mshta.exe`,
					},
					"script_or_shell": map[string]interface{}{
						"Image|endswith": []string{
							`\cmd.exe`,
							`\powershell.exe`,
							`\pwsh.exe`,
							`\wscript.exe`,
							`\cscript.exe`,
							`\rundll32.exe`,
							`\regsvr32.exe`,
						},
						"CommandLine|contains": []string{
							" -enc ", " /enc ", " -encodedcommand ", "-w hidden", "/w hidden",
							"javascript:", "scrobj.dll", "http://", "https://",
							`\temp\`, `\users\public\`, `\downloads\`,
						},
					},
				},
				Condition: "explorer_parent and (high_risk_proxy or script_or_shell)",
			},
			Tags: []string{"attack.execution", "attack.t1059", "attack.t1218"},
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
							`\Windows Defender\Exclusions\`,
							`\Windows Defender\Real-Time Protection\`,
							`\Windows Defender\Spynet\`,
							`\Windows Defender\Features\`,
							`\Windows Defender\Policy Manager\`,
							`\Windows Defender Security Center\`,
							`\Policies\Microsoft\Windows Defender\`,
							`\AppInit_DLLs`,
						},
					},
					"filter_defender_self": map[string]interface{}{
						"ProcessName": []string{
							"MsMpEng.exe",
							"MpCmdRun.exe",
							"NisSrv.exe",
							"SecurityHealthService.exe",
						},
					},
					"filter_benign_subkeys": map[string]interface{}{
						"TargetObject|contains": []string{
							`\Features\SCC\`,
							`\Features\UpdateControl`,
							`\Features\ULSMonitor`,
							`\Features\IRISCLIENT`,
							`\Image File Execution Options\DefenderAgentScan.exe`,
						},
					},
				},
				Condition: "selection and not 1 of filter_*",
			},
			Tags: []string{"attack.persistence", "attack.t1547.001"},
		},
		{
			ID:          "edr-018",
			Title:       "PowerShell ScriptBlock AMSI Bypass or Obfuscation",
			Description: "Detects PowerShell ScriptBlock (Event 4104) containing AMSI bypass, reflective memory injection, or base64-decoded dynamic execution",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2026/01/01",
			Modified:    "2026/12/23",
			Log: SigmaLog{
				Category: "ps_script",
				Product:  "windows",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection_amsi_or_mem": map[string]interface{}{
						"ScriptBlockText|contains": []string{
							"AmsiUtils",
							"amsiInitFailed",
							"AmsiScanBuffer",
							"VirtualAlloc",
							"System.Reflection.Assembly",
						},
					},
					"selection_b64_exec": map[string]interface{}{
						"ScriptBlockText|contains": "FromBase64String",
					},
					"selection_dynamic_sink": map[string]interface{}{
						"ScriptBlockText|contains": []string{
							"Invoke-Expression",
							"IEX",
							"IO.Compression",
							"MemoryStream",
						},
					},
				},
				Condition: "selection_amsi_or_mem or (selection_b64_exec and selection_dynamic_sink)",
			},
			Tags: []string{"attack.execution", "attack.defense_evasion", "attack.t1059.001", "attack.t1562.001"},
		},
		{
			ID:          "edr-019",
			Title:       "Linux SSH Authorized Keys or LD_PRELOAD Persistence Tampering",
			Description: "Detects shell commands appending or modifying authorized_keys, /etc/ld.so.preload, or /etc/sudoers",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2026/12/23",
			Modified:    "2026/12/23",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "linux",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection_target": map[string]interface{}{
						"CommandLine|contains": []string{
							".ssh/authorized_keys",
							"/etc/ld.so.preload",
							"/etc/sudoers",
						},
					},
					"selection_write": map[string]interface{}{
						"CommandLine|contains": []string{
							">>", ">", "tee ", "cp ", "mv ", "sed -i",
						},
					},
				},
				Condition: "selection_target and selection_write",
			},
			Tags: []string{"attack.persistence", "attack.t1098.004", "attack.t1574.006"},
		},
		{
			ID:          "edr-023",
			Title:       "ClickFix / Fake CAPTCHA Command Execution",
			Description: "Detects interactive Windows Run/Explorer shell launches pulling remote payloads via mshta/powershell/curl/bitsadmin typical of ClickFix campaigns",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2026/12/25",
			Modified:    "2026/12/25",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection_parent": map[string]interface{}{
						"ParentImage|endswith": `\explorer.exe`,
					},
					"selection_image": map[string]interface{}{
						"Image|endswith": []string{
							`\mshta.exe`,
							`\powershell.exe`,
							`\pwsh.exe`,
							`\cmd.exe`,
							`\conhost.exe`,
						},
					},
					"selection_lure": map[string]interface{}{
						"CommandLine|contains": []string{
							"http://",
							"https://",
							"iex(",
							"iex (",
							"irm ",
							"bitsadmin",
							"not a robot",
							"captcha",
							"verification",
						},
					},
				},
				Condition: "selection_parent and selection_image and selection_lure",
			},
			Tags: []string{"attack.initial_access", "attack.execution", "attack.t1204.002", "attack.t1059.001"},
		},
		{
			ID:          "edr-024",
			Title:       "Infostealer Browser & Cloud Credential Vault Access",
			Description: "Detects non-browser processes accessing Chrome/Edge/Brave/Firefox password vaults or cloud credential stores",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2026/12/25",
			Modified:    "2026/12/25",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection_vault": map[string]interface{}{
						"CommandLine|contains": []string{
							`\login data`,
							`\local state`,
							`cookies.sqlite`,
							`logins.json`,
							`key4.db`,
							`.aws\credentials`,
							`filezilla\recentservers.xml`,
						},
					},
					"filter_browsers": map[string]interface{}{
						"Image|endswith": []string{
							`\chrome.exe`,
							`\msedge.exe`,
							`\firefox.exe`,
							`\brave.exe`,
							`\opera.exe`,
						},
					},
				},
				Condition: "selection_vault and not filter_browsers",
			},
			Tags: []string{"attack.credential_access", "attack.t1555.003", "attack.t1552.001"},
		},
		{
			ID:          "edr-025",
			Title:       "Double-Extortion Cloud Exfiltration Tooling",
			Description: "Detects staging/exfiltration utilities (rclone, megacmd, curl upload, winscp) pushing data to remote endpoints",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2026/12/25",
			Modified:    "2026/12/25",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection_rclone": map[string]interface{}{
						"CommandLine|contains": []string{"rclone"},
					},
					"selection_rclone_op": map[string]interface{}{
						"CommandLine|contains": []string{" copy ", " sync ", " move "},
					},
					"selection_mega": map[string]interface{}{
						"CommandLine|contains": []string{"mega-put", "megacmd"},
					},
					"selection_curl_upload": map[string]interface{}{
						"CommandLine|contains|all": []string{"curl", "--upload-file"},
					},
					"selection_curl_form": map[string]interface{}{
						"CommandLine|contains|all": []string{"curl", " -F ", "@"},
					},
				},
				Condition: "(selection_rclone and selection_rclone_op) or selection_mega or selection_curl_upload or selection_curl_form",
			},
			Tags: []string{"attack.exfiltration", "attack.t1567.002", "attack.t1041"},
		},
		{
			ID:          "edr-026",
			Title:       "Vulnerable Service / Web Server Post-Exploitation (CVE RCE)",
			Description: "Detects web servers, PHP-CGI, Java/Tomcat, Print Spooler, or SQL services spawning shells or downloaders",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2026/12/25",
			Modified:    "2026/12/25",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"selection_parent": map[string]interface{}{
						"ParentImage|endswith": []string{
							`\w3wp.exe`,
							`\httpd.exe`,
							`\nginx.exe`,
							`\php-cgi.exe`,
							`\tomcat.exe`,
							`\spoolsv.exe`,
							`\sqlservr.exe`,
						},
					},
					"selection_child": map[string]interface{}{
						"Image|endswith": []string{
							`\cmd.exe`,
							`\powershell.exe`,
							`\pwsh.exe`,
							`\certutil.exe`,
							`\curl.exe`,
							`\wget.exe`,
							`\nc.exe`,
							`\ncat.exe`,
						},
					},
					"filter_compilers": map[string]interface{}{
						"Image|endswith": []string{
							`\csc.exe`,
							`\vbc.exe`,
						},
					},
				},
				Condition: "selection_parent and selection_child and not filter_compilers",
			},
			Tags: []string{"attack.initial_access", "attack.t1190", "attack.execution", "attack.t1505.003"},
		},
	}
}
