package detection

import (
	"context"
	"testing"

	pb "sentinel/pkg/common"
)

// The built-in rules are Go values whose list selectors are typed []string,
// while rules read from YAML produce []interface{}. Both shapes must be
// evaluated the same way, otherwise a shipped rule can never fire.
func TestSigma_BuiltinRulesMatch(t *testing.T) {
	tests := []struct {
		name      string
		event     *pb.Event
		agentOS   string
		wantRules []string
	}{
		{
			name: "credential dumping tool",
			event: processEvent("mimikatz.exe", `C:\Users\bob\AppData\Local\Temp\mimikatz.exe`,
				`mimikatz.exe sekurlsa::logonpasswords`, "cmd.exe"),
			agentOS:   "windows",
			wantRules: []string{"edr-007"},
		},
		{
			name: "shell started by explorer",
			event: processEvent("cmd.exe", `C:\Windows\System32\cmd.exe`, `cmd.exe /c dir`,
				`C:\Windows\explorer.exe`),
			agentOS:   "windows",
			wantRules: []string{"edr-014"},
		},
		{
			name: "encoded PowerShell",
			event: processEvent("powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				"powershell.exe -nop -w hidden -enc SQBFAFgA", `C:\Windows\explorer.exe`),
			agentOS: "windows",
			// The shell was started by explorer, which edr-014 also reports.
			wantRules: []string{"edr-001", "edr-014"},
		},
		{
			name: "shell without suspicious arguments",
			event: processEvent("powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				"powershell.exe Get-ChildItem", "services.exe"),
			agentOS:   "windows",
			wantRules: nil,
		},
	}

	engine := loadedBuiltinEngine(t)

	for _, tt := range tests {
		alerts, err := engine.EvaluateEvent(context.Background(), tt.event, tt.agentOS)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := alertIDs(alerts); !equalStrings(got, tt.wantRules) {
			t.Errorf("%s: rules = %v, want %v", tt.name, got, tt.wantRules)
		}
		for _, alert := range alerts {
			if alert.Source != RuleSourceBuiltin || alert.Engine != SigmaEngineName || alert.EngineVersion == "" {
				t.Errorf("%s: alert %s does not say where it comes from: %+v", tt.name, alert.RuleID, alert)
			}
		}
	}
}

// Known credential-management tools must not trigger the credential-dumping
// rule even though their names contain "credential".
func TestSigma_CredentialDumpingExcludesKnownCredentialTools(t *testing.T) {
	engine := loadedBuiltinEngine(t)

	notTrusted := []struct {
		name  string
		event *pb.Event
	}{
		{
			name: "docker credential helper",
			event: processEvent("docker-credential-wincred.exe", `C:\Program Files\Docker\docker-credential-wincred.exe`,
				`docker-credential-wincred.exe list`, "explorer.exe"),
		},
		{
			name:  "wincred helper",
			event: processEvent("wincred.exe", `C:\Windows\System32\wincred.exe`, `wincred.exe`, "services.exe"),
		},
	}
	for _, tt := range notTrusted {
		alerts, err := engine.EvaluateEvent(context.Background(), tt.event, "windows")
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		for _, alert := range alerts {
			if alert.RuleID == "edr-007" {
				t.Errorf("%s: credential dumping fired on a known benign tool: %v", tt.name, alertIDs(alerts))
			}
		}
	}

	// Real credential dumping tools must still be detected.
	event := processEvent("mimikatz.exe", `C:\Users\bob\AppData\Local\Temp\mimikatz.exe`,
		`mimikatz.exe sekurlsa::logonpasswords`, "explorer.exe")
	alerts, err := engine.EvaluateEvent(context.Background(), event, "windows")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, alert := range alerts {
		if alert.RuleID == "edr-007" {
			found = true
		}
	}
	if !found {
		t.Errorf("mimikatz.exe did not trigger edr-007: %v", alertIDs(alerts))
	}
}

func TestSigma_CredentialDumpingExcludesLegitLSASS(t *testing.T) {
	engine := loadedBuiltinEngine(t)

	legit := processEvent("lsass.exe", `C:\Windows\System32\lsass.exe`, "", `C:\Windows\System32\wininit.exe`)
	alerts, err := engine.EvaluateEvent(context.Background(), legit, "windows")
	if err != nil {
		t.Fatal(err)
	}
	for _, alert := range alerts {
		if alert.RuleID == "edr-007" {
			t.Errorf("legitimate lsass.exe triggered edr-007: %v", alertIDs(alerts))
		}
	}

	suspicious := []struct {
		name  string
		event *pb.Event
	}{
		{
			name:  "masqueraded lsass outside System32",
			event: processEvent("lsass.exe", `C:\Temp\lsass.exe`, "", `C:\Windows\explorer.exe`),
		},
		{
			name:  "procdump targeting lsass",
			event: processEvent("procdump.exe", `C:\Tools\procdump.exe`, `procdump.exe -ma lsass.exe C:\Temp\lsass.dmp`, `C:\Windows\System32\cmd.exe`),
		},
		{
			name:  "System32 lsass with non-wininit parent",
			event: processEvent("lsass.exe", `C:\Windows\System32\lsass.exe`, "", `C:\Windows\System32\cmd.exe`),
		},
	}
	for _, tt := range suspicious {
		alerts, err := engine.EvaluateEvent(context.Background(), tt.event, "windows")
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		found := false
		for _, alert := range alerts {
			if alert.RuleID == "edr-007" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s did not trigger edr-007: %v", tt.name, alertIDs(alerts))
		}
	}
}

// Common Node.js usage must not trigger the NodeJS JavaScript-execution rule.
func TestSigma_NodeJSExcludesKnownUsage(t *testing.T) {
	rule := parseRule(t, `
title: NodeJS Execution of JavaScript File
id: test-nodejs-filter
level: low
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\node.exe'
        - OriginalFileName: 'node.exe'
        - Product: 'Node.js'
    selection_cmd:
        CommandLine|contains: '.js'
    filter_known_nodejs:
        CommandLine|contains:
            - '\node_modules\'
            - '\npm\'
            - '\npx\'
            - 'package.json'
            - 'node.exe -e'
            - 'npm '
            - 'npx '
    condition: all of selection_* and not filter_known_nodejs
`)
	engine := engineWith(t, rule)

	benign := []struct {
		name  string
		event *pb.Event
	}{
		{
			name: "node_modules script",
			event: processEvent("node.exe", `C:\Program Files\nodejs\node.exe`,
				`node C:\app\node_modules\webpack\bin\webpack.js`, "explorer.exe"),
		},
		{
			name: "npm install",
			event: processEvent("node.exe", `C:\Program Files\nodejs\node.exe`,
				`C:\Program Files\nodejs\node.exe npm install`, "explorer.exe"),
		},
	}
	for _, tt := range benign {
		alerts, _ := engine.EvaluateEvent(context.Background(), tt.event, "windows")
		if len(alerts) != 0 {
			t.Errorf("%s: rule fired on benign node.js usage: %v", tt.name, alertIDs(alerts))
		}
	}

	// Suspicious node.js invocation outside known paths must still alert.
	alerts, _ := engine.EvaluateEvent(context.Background(), processEvent("node.exe", `C:\Temp\malicious\node.exe`,
		`node C:\Temp\payload.js`, "explorer.exe"), "windows")
	if len(alerts) == 0 {
		t.Errorf("suspicious node.js usage did not trigger the rule")
	}
}

func TestSigma_BuiltinRulesIgnoreOtherLogSources(t *testing.T) {
	engine := loadedBuiltinEngine(t)

	// edr-009 (scheduled_task) lists "*update*" but its log source is not
	// process creation: it must not fire on a process event.
	event := processEvent("update.exe", `C:\Temp\update.exe`, `update.exe /silent`, "cmd.exe")
	alerts, err := engine.EvaluateEvent(context.Background(), event, "windows")
	if err != nil {
		t.Fatal(err)
	}
	for _, alert := range alerts {
		if alert.RuleID == "edr-009" || alert.RuleID == "edr-006" || alert.RuleID == "edr-015" {
			t.Errorf("rule %s fired on a process event although its log source is not process creation", alert.RuleID)
		}
	}
}

func TestSigma_InvalidHashIsNotOfferedToRules(t *testing.T) {
	engine := engineWith(t, parseRule(t, `
title: Known tool by hash
id: test-sha256
level: high
logsource:
    category: process_creation
detection:
    selection:
        sha256: 'd41d8cd98f00b204e9800998ecf8427e'
    condition: selection
`))

	// The value is an MD5 digest placed where a SHA-256 is expected.
	event := processEvent("x.exe", `C:\Temp\x.exe`, "x.exe", "")
	event.GetProcess().Hash = "D41D8CD98F00B204E9800998ECF8427E"
	alerts, err := engine.EvaluateEvent(context.Background(), event, "windows")
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 0 {
		t.Fatalf("a value that is not a SHA-256 matched a SHA-256 rule: %v", alertIDs(alerts))
	}

	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	engine = engineWith(t, parseRule(t, `
title: Known tool by hash
id: test-sha256-valid
level: high
logsource:
    category: process_creation
detection:
    selection:
        Hashes|contains: 'SHA256=`+digest+`'
    condition: selection
`))
	event.GetProcess().Hash = "  " + upper(digest) + " "
	alerts, err = engine.EvaluateEvent(context.Background(), event, "windows")
	if err != nil || len(alerts) != 1 {
		t.Fatalf("a valid SHA-256 in upper case did not match: alerts=%v err=%v", alertIDs(alerts), err)
	}
}

// The IPv4-mapped spelling of an address is the same address for a rule.
func TestSigma_AddressesAreComparedInCanonicalForm(t *testing.T) {
	engine := engineWith(t, parseRule(t, `
title: Connection to a known address
id: test-destination
level: medium
logsource:
    category: network_connection
detection:
    selection:
        DestinationIp: '203.0.113.7'
        DestinationPort: 4444
    condition: selection
`))

	event := networkEvent("powershell.exe", "::ffff:203.0.113.7", 4444)
	alerts, err := engine.EvaluateEvent(context.Background(), event, "windows")
	if err != nil || len(alerts) != 1 {
		t.Fatalf("alerts=%v err=%v", alertIDs(alerts), err)
	}

	// An address that is not one is not rewritten into anything.
	event = networkEvent("powershell.exe", "not-an-ip", 4444)
	if alerts, err = engine.EvaluateEvent(context.Background(), event, "windows"); err != nil || len(alerts) != 0 {
		t.Fatalf("alerts=%v err=%v", alertIDs(alerts), err)
	}
}

func upper(s string) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'a' && c <= 'f' {
			out[i] = c - 'a' + 'A'
		}
	}
	return string(out)
}

// loadedBuiltinEngine loads the engine the way the server does, with an
// empty rules directory so only the built-in rules are present.
func loadedBuiltinEngine(t *testing.T) *DetectionEngine {
	t.Helper()
	t.Setenv("SIGMA_RULES_PATH", t.TempDir())
	engine := NewDetectionEngine()
	if err := engine.LoadSigmaRules(); err != nil {
		t.Fatal(err)
	}
	return engine
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
