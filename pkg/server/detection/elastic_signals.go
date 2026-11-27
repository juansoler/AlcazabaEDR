package detection

type ElasticSignal struct {
	Name        string
	Description string
	Query       string
	Score       int
	Severity    string
	MITRETactic string
	MITREID     string
}

var ElasticSignals = []ElasticSignal{
	{
		Name:        "powershell_encoded",
		Description: "PowerShell executed with encoded command",
		Query:       "process.name:\"powershell.exe\" AND process.command_line:(*encodedcommand* OR *-enc*)",
		Score:       30,
		Severity:    "high",
		MITRETactic: "T1059.001",
		MITREID:     "T1059.001",
	},
	{
		Name:        "powershell_iex",
		Description: "PowerShell using Invoke-Expression (IEX)",
		Query:       "process.command_line:(*iex* OR *invoke-expression*)",
		Score:       25,
		Severity:    "high",
		MITRETactic: "T1059.001",
		MITREID:     "T1059.001",
	},
	{
		Name:        "lolbin_rundll32_network",
		Description: "Rundll32 making network connection",
		Query:       "process.name:\"rundll32.exe\" AND destination.ip:*",
		Score:       20,
		Severity:    "medium",
		MITRETactic: "T1218.011",
		MITREID:     "T1218.011",
	},
	{
		Name:        "lolbin_regsvr32_network",
		Description: "Regsvr32 making network connection",
		Query:       "process.name:\"regsvr32.exe\" AND destination.ip:*",
		Score:       20,
		Severity:    "medium",
		MITRETactic: "T1218.011",
		MITREID:     "T1218.011",
	},
	{
		Name:        "lolbin_mshta",
		Description: "Mshta executing from suspicious location",
		Query:       "process.name:\"mshta.exe\" AND (process.executable:*AppData* OR process.executable:*Temp*)",
		Score:       25,
		Severity:    "high",
		MITRETactic: "T1218.005",
		MITREID:     "T1218.005",
	},
	{
		Name:        "suspicious_temp_execution",
		Description: "Process executed from Temp or AppData",
		Query:       "process.executable:(*AppData* OR *Temp* OR */tmp/*)",
		Score:       20,
		Severity:    "medium",
		MITRETactic: "T1027",
		MITREID:     "T1027",
	},
	{
		Name:        "rdp_suspicious_login",
		Description: "RDP login outside business hours or from unusual source",
		Query:       "event.code:4624 AND winlog.event_data.LogonType:10",
		Score:       25,
		Severity:    "high",
		MITRETactic: "T1021.001",
		MITREID:     "T1021.001",
	},
	{
		Name:        "failed_logins_threshold",
		Description: "Multiple failed login attempts detected",
		Query:       "event.code:4625 AND @timestamp:\"now-15m\"",
		Score:       15,
		Severity:    "medium",
		MITRETactic: "T1110",
		MITREID:     "T1110",
	},
	{
		Name:        "service_creation",
		Description: "New Windows service created",
		Query:       "event.action:\"service-installed\" OR (process.name:\"sc.exe\" AND process.command_line:*create*)",
		Score:       25,
		Severity:    "high",
		MITRETactic: "T1543.003",
		MITREID:     "T1543.003",
	},
	{
		Name:        "scheduled_task_creation",
		Description: "Scheduled task created",
		Query:       "process.name:\"schtasks.exe\" AND process.command_line:*create*",
		Score:       20,
		Severity:    "medium",
		MITRETactic: "T1053.005",
		MITREID:     "T1053.005",
	},
	{
		Name:        "suspicious_dns_query",
		Description: "DNS query to suspicious domain",
		Query:       "dns.question.name:* AND event.category:dns",
		Score:       15,
		Severity:    "medium",
		MITRETactic: "T1071.004",
		MITREID:     "T1071.004",
	},
	{
		Name:        "linux_curl_download",
		Description: "Curl used to download content from internet",
		Query:       "process.name:\"curl\" AND destination.ip:*",
		Score:       15,
		Severity:    "medium",
		MITRETactic: "T1105",
		MITREID:     "T1105",
	},
	{
		Name:        "linux_wget_download",
		Description: "Wget used to download content from internet",
		Query:       "process.name:\"wget\" AND destination.ip:*",
		Score:       15,
		Severity:    "medium",
		MITRETactic: "T1105",
		MITREID:     "T1105",
	},
	{
		Name:        "linux_netcat_reverse_shell",
		Description: "Netcat connecting out (potential reverse shell)",
		Query:       "process.name:(\"nc\" OR \"ncat\") AND destination.ip:*",
		Score:       35,
		Severity:    "critical",
		MITRETactic: "T1059.004",
		MITREID:     "T1059.004",
	},
	{
		Name:        "linux_passwd_modification",
		Description: "/etc/passwd or /etc/shadow modified",
		Query:       "file.path:(\"/etc/passwd\" OR \"/etc/shadow\") AND file.event_action:\"modify\"",
		Score:       35,
		Severity:    "critical",
		MITRETactic: "T1003.001",
		MITREID:     "T1003.001",
	},
	{
		Name:        "linux_user_creation",
		Description: "New local user created",
		Query:       "process.name:(\"useradd\" OR \"usermod\")",
		Score:       25,
		Severity:    "high",
		MITRETactic: "T1136",
		MITREID:     "T1136",
	},
	{
		Name:        "linux_auditd_suspicious",
		Description: "Suspicious command detected by auditd",
		Query:       "event.category:process AND process.executable:(*/tmp/* OR *AppData*)",
		Score:       20,
		Severity:    "medium",
		MITRETactic: "T1027",
		MITREID:     "T1027",
	},
	{
		Name:        "powershell_spawned_by_office",
		Description: "PowerShell spawned by Office application",
		Query:       "process.parent.name:(\"winword.exe\" OR \"excel.exe\" OR \"powerpnt.exe\") AND process.name:\"powershell.exe\"",
		Score:       35,
		Severity:    "high",
		MITRETactic: "T1059.001",
		MITREID:     "T1059.001",
	},
	{
		Name:        "certutil_download",
		Description: "Certutil used to download or decode",
		Query:       "process.name:\"certutil.exe\" AND process.command_line:(*urlcache* OR *decode*)",
		Score:       25,
		Severity:    "high",
		MITRETactic: "T1105",
		MITREID:     "T1105",
	},
	{
		Name:        "bitsadmin_download",
		Description: "Bitsadmin used for file transfer",
		Query:       "process.name:\"bitsadmin.exe\"",
		Score:       20,
		Severity:    "medium",
		MITRETactic: "T1105",
		MITREID:     "T1105",
	},
}

func GetElasticSignals() []ElasticSignal {
	return ElasticSignals
}

func GetElasticSignalByName(name string) *ElasticSignal {
	for _, s := range ElasticSignals {
		if s.Name == name {
			return &s
		}
	}
	return nil
}

func ScoreElasticEvent(event map[string]interface{}) []ElasticSignal {
	matched := []ElasticSignal{}
	return matched
}
