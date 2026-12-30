package detection

import (
	"fmt"
	"sort"
	"strings"
)

// MITRE ATT&CK Enterprise support: every engine labels its alerts with the
// Sigma tag convention ("attack.<tactic>" and "attack.t<id>[.<sub>]"). The
// Alert service turns those tags into the explicit MitreTechniques field the
// UI shows in its MITRE ATT&CK tab, so an analyst reads
// "T1059.001 - PowerShell" instead of the raw tag list.
//
// The catalog covers the techniques the engines of this server reference.
// A technique that is not cataloged is still reported, by its ID alone:
// the mapping enriches the label, it never hides a technique.

// MitreTechniqueName is one catalog entry: the official ATT&CK name and the
// tactics the technique belongs to (normalized to the Sigma hyphen form).
type MitreTechniqueName struct {
	Name    string
	Tactics []string
}

// mitreCatalog maps a technique ID ("T1059.001") to its ATT&CK name.
var mitreCatalog = map[string]MitreTechniqueName{
	"T1003":     {"OS Credential Dumping", []string{"credential-access"}},
	"T1003.001": {"LSASS Memory", []string{"credential-access"}},
	"T1003.002": {"Security Account Manager", []string{"credential-access"}},
	"T1003.008": {"/etc/passwd and /etc/shadow", []string{"credential-access"}},
	"T1005":     {"Data from Local System", []string{"collection"}},
	"T1016":     {"System Network Configuration Discovery", []string{"discovery"}},
	"T1021.001": {"Remote Desktop Protocol", []string{"lateral-movement"}},
	"T1021.002": {"SMB/Windows Admin Shares", []string{"lateral-movement"}},
	"T1021.003": {"Distributed Component Object Model", []string{"lateral-movement"}},
	"T1027":     {"Obfuscated Files or Information", []string{"defense-evasion"}},
	"T1036":     {"Masquerading", []string{"defense-evasion"}},
	"T1036.003": {"Rename System Utilities", []string{"defense-evasion"}},
	"T1036.005": {"Match Legitimate Name or Location", []string{"defense-evasion"}},
	"T1041":     {"Exfiltration Over C2 Channel", []string{"exfiltration"}},
	"T1047":     {"Windows Management Instrumentation", []string{"execution"}},
	"T1048":     {"Exfiltration Over Alternative Protocol", []string{"exfiltration"}},
	"T1053":     {"Scheduled Task/Job", []string{"execution", "persistence", "privilege-escalation"}},
	"T1053.003": {"Cron", []string{"execution", "persistence", "privilege-escalation"}},
	"T1053.005": {"Scheduled Task", []string{"execution", "persistence", "privilege-escalation"}},
	"T1055":     {"Process Injection", []string{"defense-evasion", "privilege-escalation"}},
	"T1055.001": {"Dynamic-link Library Injection", []string{"defense-evasion", "privilege-escalation"}},
	"T1055.012": {"Process Hollowing", []string{"defense-evasion", "privilege-escalation"}},
	"T1059":     {"Command and Scripting Interpreter", []string{"execution"}},
	"T1059.001": {"PowerShell", []string{"execution"}},
	"T1059.003": {"Windows Command Shell", []string{"execution"}},
	"T1059.004": {"Unix Shell", []string{"execution"}},
	"T1068":     {"Exploitation for Privilege Escalation", []string{"privilege-escalation"}},
	"T1070.001": {"Clear Windows Event Logs", []string{"defense-evasion"}},
	"T1071":     {"Application Layer Protocol", []string{"command-and-control"}},
	"T1071.001": {"Web Protocols", []string{"command-and-control"}},
	"T1071.004": {"DNS", []string{"command-and-control"}},
	"T1082":     {"System Information Discovery", []string{"discovery"}},
	"T1087":     {"Account Discovery", []string{"discovery"}},
	"T1087.002": {"Domain Account", []string{"discovery"}},
	"T1098.004": {"SSH Authorized Keys", []string{"persistence", "privilege-escalation"}},
	"T1112":     {"Modify Registry", []string{"defense-evasion"}},
	"T1190":     {"Exploit Public-Facing Application", []string{"initial-access"}},
	"T1204":     {"User Execution", []string{"execution"}},
	"T1204.002": {"Malicious File", []string{"execution"}},
	"T1218":     {"System Binary Proxy Execution", []string{"defense-evasion"}},
	"T1218.005": {"Mshta", []string{"defense-evasion"}},
	"T1218.010": {"Regsvr32", []string{"defense-evasion"}},
	"T1218.011": {"Rundll32", []string{"defense-evasion"}},
	"T1485":     {"Data Destruction", []string{"impact"}},
	"T1486":     {"Data Encrypted for Impact", []string{"impact"}},
	"T1490":     {"Inhibit System Recovery", []string{"impact"}},
	"T1496":     {"Resource Hijacking", []string{"impact"}},
	"T1505.003": {"Web Shell", []string{"persistence"}},
	"T1543.003": {"Windows Service", []string{"persistence", "privilege-escalation"}},
	"T1547.001": {"Registry Run Keys / Startup Folder", []string{"persistence", "privilege-escalation"}},
	"T1548.001": {"Setuid and Setgid", []string{"privilege-escalation", "defense-evasion"}},
	"T1548.002": {"Bypass User Account Control", []string{"privilege-escalation", "defense-evasion"}},
	"T1552.001": {"Credentials In Files", []string{"credential-access"}},
	"T1555":     {"Credentials from Password Stores", []string{"credential-access"}},
	"T1555.003": {"Credentials from Web Browsers", []string{"credential-access"}},
	"T1560.001": {"Archive via Utility", []string{"collection"}},
	"T1562.001": {"Disable or Modify Tools", []string{"defense-evasion"}},
	"T1565.001": {"Stored Data Manipulation", []string{"impact"}},
	"T1566":     {"Phishing", []string{"initial-access"}},
	"T1566.001": {"Spearphishing Attachment", []string{"initial-access"}},
	"T1566.002": {"Spearphishing Link", []string{"initial-access"}},
	"T1567.002": {"Exfiltration to Cloud Storage", []string{"exfiltration"}},
	"T1569.002": {"Service Execution", []string{"execution"}},
	"T1574.001": {"DLL Search Order Hijacking", []string{"persistence", "privilege-escalation", "defense-evasion"}},
	"T1574.002": {"DLL Side-Loading", []string{"persistence", "privilege-escalation", "defense-evasion"}},
	"T1574.006": {"Dynamic Linker Hijacking", []string{"persistence", "privilege-escalation", "defense-evasion"}},
	"T1595":     {"Active Scanning", []string{"reconnaissance"}},
}

// d3fendByTechnique maps ATT&CK technique prefixes to official MITRE D3FEND
// countermeasures for deterministic remediation guidance in JEV.
var d3fendByTechnique = map[string][]string{
	"T1003": {"D3-LMP - Local Account Monitoring", "D3-CR - Credential Rotation", "D3-PSA - Process Spawn Analysis"},
	"T1021": {"D3-NTF - Network Traffic Filtering", "D3-MFA - Multi-Factor Authentication"},
	"T1036": {"D3-PLA - Process Lineage Analysis", "D3-FAPA - File Analysis"},
	"T1041": {"D3-NTF - Network Traffic Filtering", "D3-DNSTA - DNS Traffic Analysis"},
	"T1047": {"D3-PSA - Process Spawn Analysis", "D3-EAL - Execution Isolation"},
	"T1053": {"D3-PSA - Process Spawn Analysis", "D3-SFA - System File Analysis"},
	"T1055": {"D3-PSA - Process Spawn Analysis", "D3-EAL - Execution Isolation"},
	"T1059": {"D3-PSA - Process Spawn Analysis", "D3-CS - Command Scripting Control"},
	"T1071": {"D3-DNSTA - DNS Traffic Analysis", "D3-NTF - Network Traffic Filtering"},
	"T1098": {"D3-SFA - System File Analysis", "D3-CR - Credential Rotation"},
	"T1190": {"D3-NTF - Network Traffic Filtering", "D3-EAL - Execution Isolation"},
	"T1204": {"D3-FAPA - File Analysis", "D3-CS - Command Scripting Control"},
	"T1218": {"D3-PSA - Process Spawn Analysis", "D3-PLA - Process Lineage Analysis"},
	"T1486": {"D3-DF - Decoy Files", "D3-SFA - System File Analysis"},
	"T1490": {"D3-PSA - Process Spawn Analysis", "D3-SFA - System File Analysis"},
	"T1505": {"D3-PLA - Process Lineage Analysis", "D3-SFA - System File Analysis"},
	"T1543": {"D3-SFA - System File Analysis", "D3-PLA - Process Lineage Analysis"},
	"T1547": {"D3-SFA - System File Analysis", "D3-PSA - Process Spawn Analysis"},
	"T1552": {"D3-CR - Credential Rotation", "D3-DF - Decoy Files"},
	"T1555": {"D3-CR - Credential Rotation", "D3-SFA - System File Analysis"},
	"T1562": {"D3-SFA - System File Analysis", "D3-PSA - Process Spawn Analysis"},
	"T1566": {"D3-FAPA - File Analysis", "D3-NTF - Network Traffic Filtering"},
	"T1567": {"D3-NTF - Network Traffic Filtering", "D3-DNSTA - DNS Traffic Analysis"},
	"T1574": {"D3-SFA - System File Analysis", "D3-FAPA - File Analysis"},
	"T1595": {"D3-NTF - Network Traffic Filtering", "D3-DF - Decoy Files"},
}

// D3FENDCountermeasuresForTags returns deduplicated MITRE D3FEND
// countermeasures matching the ATT&CK tags on an alert.
func D3FENDCountermeasuresForTags(tags []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, tag := range tags {
		id, ok := mitreTechniqueID(tag)
		if !ok {
			continue
		}
		base := id
		if dot := strings.IndexByte(id, '.'); dot >= 0 {
			base = id[:dot]
		}
		for _, cm := range d3fendByTechnique[base] {
			if !seen[cm] {
				seen[cm] = true
				out = append(out, cm)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ExtractMitreTechniques collects the ATT&CK technique tags of an alert and
// renders them as "T1059.001 - PowerShell". Both Sigma spellings of the
// tactic separator are irrelevant here, but technique tags written with
// underscores or hyphens ("attack.t1059.001") are both accepted. The result
// is deduplicated and sorted by ID, so the same rule set always renders the
// same list.
func ExtractMitreTechniques(tags []string) []string {
	seen := make(map[string]bool)
	techniques := make([]string, 0, 4)
	for _, tag := range tags {
		id, ok := mitreTechniqueID(tag)
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		if entry, cataloged := mitreCatalog[id]; cataloged {
			techniques = append(techniques, fmt.Sprintf("%s - %s", id, entry.Name))
			continue
		}
		techniques = append(techniques, id)
	}
	sort.Strings(techniques)
	if len(techniques) == 0 {
		return nil
	}
	return techniques
}

// mitreTechniqueID reports whether a tag names an ATT&CK technique
// ("attack.t1059.001", in either separator style) and returns its canonical
// ID ("T1059.001").
func mitreTechniqueID(tag string) (string, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(tag))
	if !strings.HasPrefix(trimmed, "attack.t") {
		return "", false
	}
	id := strings.ToUpper(strings.TrimPrefix(trimmed, "attack."))
	// The ID shape is fixed: T + 4 digits + optional sub-technique. Anything
	// else is a tag that merely starts with "attack.t" and is not a technique.
	rest := id[1:]
	dot := strings.IndexByte(rest, '.')
	if dot >= 0 {
		if !isDigits(rest[:dot]) || !isDigits(rest[dot+1:]) || len(rest[dot+1:]) != 3 {
			return "", false
		}
	} else if !isDigits(rest) {
		return "", false
	}
	return id, true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// MitreTactics returns the ATT&CK tactics named by the tags, normalized to
// the Sigma hyphen form ("attack.command_and_control" and
// "attack.command-and-control" both yield "command-and-control").
func MitreTactics(tags []string) []string {
	seen := make(map[string]bool)
	tactics := make([]string, 0, 2)
	for _, tag := range tags {
		trimmed := strings.ToLower(strings.TrimSpace(tag))
		if !strings.HasPrefix(trimmed, "attack.") {
			continue
		}
		name := strings.ReplaceAll(strings.TrimPrefix(trimmed, "attack."), "_", "-")
		if _, isTechnique := mitreTechniqueID(tag); isTechnique {
			continue // a technique, not a tactic
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		tactics = append(tactics, name)
	}
	sort.Strings(tactics)
	return tactics
}
