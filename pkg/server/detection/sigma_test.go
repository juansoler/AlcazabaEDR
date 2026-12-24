package detection

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	pb "sentinel/pkg/common"
)

// parseRule unmarshals a rule written as YAML, exactly as the loader does.
func parseRule(t *testing.T, text string) *SigmaRule {
	t.Helper()
	var rule SigmaRule
	if err := yaml.Unmarshal([]byte(text), &rule); err != nil {
		t.Fatalf("parsing rule: %v", err)
	}
	return &rule
}

func processEvent(name, path, commandLine, parent string) *pb.Event {
	return &pb.Event{
		EventId: "evt-1", HostId: "host-1",
		EventType: pb.EventType_EVENT_TYPE_PROCESS,
		EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
			Pid: 42, Name: name, Path: path, CommandLine: commandLine, ParentName: parent,
		}},
	}
}

func networkEvent(process string, remote string, port int32) *pb.Event {
	return &pb.Event{
		EventId: "evt-2", HostId: "host-1",
		EventType: pb.EventType_EVENT_TYPE_NETWORK,
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol: "tcp", LocalAddress: "10.0.0.5", LocalPort: 51000,
			RemoteAddress: remote, RemotePort: port, ProcessName: process,
		}},
	}
}

func engineWith(t *testing.T, rules ...*SigmaRule) *DetectionEngine {
	t.Helper()
	engine := NewDetectionEngine()
	for _, rule := range rules {
		engine.sigmaRules = append(engine.sigmaRules, *rule)
	}
	engine.compile()
	return engine
}

func alertIDs(alerts []Alert) []string {
	ids := make([]string, 0, len(alerts))
	for _, alert := range alerts {
		ids = append(ids, alert.RuleID)
	}
	return ids
}

const encodedPowerShellRule = `
title: Encoded PowerShell
id: test-encoded-powershell
level: high
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains:
            - ' -enc '
            - ' -encodedcommand '
    condition: selection
`

func TestSigma_MatchesProcessEvent(t *testing.T) {
	rule := parseRule(t, encodedPowerShellRule)
	engine := engineWith(t, rule)

	alerts, err := engine.EvaluateEvent(context.Background(), processEvent(
		"powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		`powershell.exe -nop -enc SQBFAFgA`, `C:\Windows\explorer.exe`), "windows")
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("alerts = %v, want the encoded PowerShell rule to fire", alertIDs(alerts))
	}
	if alerts[0].Severity != "high" || alerts[0].Score != 80 || alerts[0].DetectionMethod != "sigma" {
		t.Fatalf("alert = %+v", alerts[0])
	}
}

func TestSigma_DoesNotMatchOrdinaryActivity(t *testing.T) {
	rule := parseRule(t, encodedPowerShellRule)
	engine := engineWith(t, rule)

	for name, event := range map[string]*pb.Event{
		"no encoded argument": processEvent("powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `powershell.exe Get-ChildItem`, ""),
		"wrong image":         processEvent("cmd.exe", `C:\Windows\System32\cmd.exe`, `cmd.exe -enc SQBFAFgA`, ""),
		"wrong OS":            processEvent("powershell.exe", `/usr/bin/powershell.exe`, `powershell.exe -enc x`, ""),
	} {
		agentOS := "windows"
		if name == "wrong OS" {
			agentOS = "linux"
		}
		alerts, err := engine.EvaluateEvent(context.Background(), event, agentOS)
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 0 {
			t.Errorf("%s: unexpected alerts %v", name, alertIDs(alerts))
		}
	}
}

func TestSigma_ConditionOperators(t *testing.T) {
	rule := parseRule(t, `
title: Operators
id: test-operators
level: medium
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith: '\rundll32.exe'
    suspicious:
        CommandLine|contains: 'javascript'
    filter:
        User|endswith: '\svc_backup'
    condition: selection and suspicious and not filter
`)
	engine := engineWith(t, rule)
	ctx := context.Background()

	event := processEvent("rundll32.exe", `C:\Windows\System32\rundll32.exe`, `rundll32.exe javascript:alert(1)`, "")
	alerts, _ := engine.EvaluateEvent(ctx, event, "windows")
	if len(alerts) != 1 {
		t.Fatalf("alerts = %v, want one", alertIDs(alerts))
	}

	// The filter must suppress the alert.
	filtered := event
	filtered.EventData = &pb.Event_Process{Process: &pb.ProcessEvent{
		Pid: 42, Name: "rundll32.exe", Path: `C:\Windows\System32\rundll32.exe`,
		CommandLine: "rundll32.exe javascript:alert(1)", User: `CONTOSO\svc_backup`,
	}}
	alerts, _ = engine.EvaluateEvent(ctx, filtered, "windows")
	if len(alerts) != 0 {
		t.Fatalf("filter ignored: %v", alertIDs(alerts))
	}

	// "and" requires both selectors.
	alerts, _ = engine.EvaluateEvent(ctx, processEvent("rundll32.exe", `C:\Windows\System32\rundll32.exe`, `rundll32.exe shell32.dll,Control_RunDLL`, ""), "windows")
	if len(alerts) != 0 {
		t.Fatalf("condition with and matched a partial selector: %v", alertIDs(alerts))
	}
}

func TestSigma_QuantifiersAndParentheses(t *testing.T) {
	rule := parseRule(t, `
title: Quantifiers
id: test-quantifiers
level: low
logsource:
    category: process_creation
detection:
    selection_img:
        Image|endswith: '\cmd.exe'
    selection_arg1:
        CommandLine|contains: 'whoami'
    selection_arg2:
        CommandLine|contains: 'net user'
    filter_known:
        User|endswith: '\administrator'
    condition: selection_img and 1 of selection_arg* and not filter_known
`)
	engine := engineWith(t, rule)
	ctx := context.Background()

	if alerts, _ := engine.EvaluateEvent(ctx, processEvent("cmd.exe", `C:\Windows\System32\cmd.exe`, `cmd.exe /c net user`, ""), "windows"); len(alerts) != 1 {
		t.Errorf("quantifier did not match: %v", alertIDs(alerts))
	}
	if alerts, _ := engine.EvaluateEvent(ctx, processEvent("cmd.exe", `C:\Windows\System32\cmd.exe`, `cmd.exe /c dir`, ""), "windows"); len(alerts) != 0 {
		t.Errorf("quantifier matched without any selection_arg: %v", alertIDs(alerts))
	}
	// The "not filter_known" must suppress the alert when the user matches.
	filtered := processEvent("cmd.exe", `C:\Windows\System32\cmd.exe`, `cmd.exe /c whoami`, "")
	filtered.EventData = &pb.Event_Process{Process: &pb.ProcessEvent{
		Pid: 42, Name: "cmd.exe", Path: `C:\Windows\System32\cmd.exe`,
		CommandLine: "cmd.exe /c whoami", User: `CONTOSO\administrator`,
	}}
	if alerts, _ := engine.EvaluateEvent(ctx, filtered, "windows"); len(alerts) != 0 {
		t.Errorf("not filter_known was ignored: %v", alertIDs(alerts))
	}
}

func TestSigma_AllOfThemAndParentheses(t *testing.T) {
	for _, condition := range []string{
		"all of them",
		"(selection_one or selection_two) and all of them",
		"all of (selection_*)",
	} {
		rule := parseRule(t, `
title: All
id: test-all
level: low
logsource:
    category: process_creation
detection:
    selection_one:
        Image|endswith: '\cmd.exe'
    selection_two:
        CommandLine|contains: 'whoami'
    condition: `+condition)
		engine := engineWith(t, rule)
		alerts, _ := engine.EvaluateEvent(context.Background(),
			processEvent("cmd.exe", `C:\Windows\System32\cmd.exe`, `cmd.exe /c whoami`, ""), "windows")
		if len(alerts) != 1 {
			t.Errorf("condition %q: alerts = %v, want one", condition, alertIDs(alerts))
		}
	}
}

func TestSigma_KeywordAndNetworkRules(t *testing.T) {
	keyword := parseRule(t, `
title: Keywords
id: test-keywords
level: medium
logsource:
    category: process_creation
detection:
    keywords:
        - 'mimikatz'
        - 'sekurlsa'
    condition: keywords
`)
	network := parseRule(t, `
title: C2 port
id: test-network
level: high
logsource:
    category: network_connection
detection:
    selection:
        DestinationPort:
            - 4444
            - 31337
    condition: selection
`)
	engine := engineWith(t, keyword, network)
	ctx := context.Background()

	alerts, _ := engine.EvaluateEvent(ctx, processEvent("m.exe", `C:\Tools\m.exe`, `mimikatz.exe sekurlsa::logonpasswords`, ""), "windows")
	if len(alerts) != 1 || alerts[0].RuleID != "test-keywords" {
		t.Fatalf("keyword rule: %v", alertIDs(alerts))
	}

	alerts, _ = engine.EvaluateEvent(ctx, networkEvent(`C:\Windows\System32\cmd.exe`, "203.0.113.7", 4444), "windows")
	if len(alerts) != 1 || alerts[0].RuleID != "test-network" {
		t.Fatalf("network rule: %v", alertIDs(alerts))
	}

	// A network rule must not be evaluated against a process event and vice versa.
	alerts, _ = engine.EvaluateEvent(ctx, processEvent("cmd.exe", `C:\Windows\System32\cmd.exe`, `cmd.exe`, ""), "windows")
	for _, alert := range alerts {
		if alert.RuleID == "test-network" {
			t.Fatal("network rule matched a process event")
		}
	}
}

func TestSigma_Base64OffsetAndWindash(t *testing.T) {
	base64Rule := parseRule(t, `
title: Encoded whoami
id: test-base64
level: high
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|base64offset|contains: 'whoami'
    condition: selection
`)
	engine := engineWith(t, base64Rule)
	// base64("  whoami") = "ICB3aG9hbWk="; the offset form drops the two
	// leading characters that depend on the unknown prefix.
	alerts, _ := engine.EvaluateEvent(context.Background(),
		processEvent("powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `powershell.exe -enc ICB3aG9hbWk=`, ""), "windows")
	if len(alerts) != 1 {
		t.Fatalf("base64offset rule did not match: %v", alertIDs(alerts))
	}

	windashRule := parseRule(t, `
title: Windash
id: test-windash
level: medium
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|windash|contains: '-enc'
    condition: selection
`)
	engine = engineWith(t, windashRule)
	for _, commandLine := range []string{"powershell -enc x", "powershell /enc x"} {
		alerts, _ := engine.EvaluateEvent(context.Background(),
			processEvent("powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, commandLine, ""), "windows")
		if len(alerts) != 1 {
			t.Errorf("windash did not match %q: %v", commandLine, alertIDs(alerts))
		}
	}
}

func TestSigma_UnsupportedRulesAreSkipped(t *testing.T) {
	tests := map[string]string{
		"aggregation":      "selection | count() > 5",
		"utf16 modifier":   "selection",
		"unknown selector": "missing_selection",
	}
	for name, condition := range tests {
		modifier := "contains"
		if name == "utf16 modifier" {
			modifier = "utf16|contains"
		}
		rule := parseRule(t, `
title: Unsupported
id: test-unsupported
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|`+modifier+`: 'powershell'
    condition: `+condition)
		engine := engineWith(t, rule)
		if engine.sigmaRules[0].compileErr == nil {
			t.Errorf("%s: rule was not rejected", name)
		}
		alerts, err := engine.EvaluateEvent(context.Background(), processEvent("x.exe", `C:\x.exe`, "powershell", ""), "windows")
		if err != nil || len(alerts) != 0 {
			t.Errorf("%s: skipped rule produced %v (%v)", name, alertIDs(alerts), err)
		}
	}
}

// The bug that made the whole corpus inert: SigmaRule used json tags, so
// yaml.v3 never filled Log (logsource) and every rule failed the log source
// check.
func TestSigma_RuleFilesLoadAndMatch(t *testing.T) {
	engine := NewDetectionEngine()
	t.Setenv("SIGMA_RULES_PATH", filepath.Join("..", "..", "..", "rules", "sigma"))
	if err := engine.LoadSigmaRules(); err != nil {
		t.Fatal(err)
	}
	if len(engine.sigmaRules) < 1000 {
		t.Fatalf("only %d rules loaded", len(engine.sigmaRules))
	}

	withCategory := 0
	for _, rule := range engine.sigmaRules {
		if rule.Log.Category != "" && rule.Title != "" {
			withCategory++
		}
	}
	if withCategory < 500 {
		t.Fatalf("only %d rules have a logsource and a title; the YAML tags are broken", withCategory)
	}
	if skipped := engine.GetRuleStats()["skipped"]; skipped*100/len(engine.sigmaRules) > 60 {
		t.Fatalf("%d of %d rules were skipped", skipped, len(engine.sigmaRules))
	}

	// A real SigmaHQ rule must fire on the activity it describes.
	event := processEvent("powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		`powershell.exe -nop -w hidden -encodedcommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA`, `C:\Windows\explorer.exe`)
	alerts, err := engine.EvaluateEvent(context.Background(), event, "windows")
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) == 0 {
		t.Fatal("no rule from the SigmaHQ corpus matched encoded PowerShell")
	}
	for _, alert := range alerts {
		if !strings.Contains(alert.RuleID, "-") && alert.RuleID == "" {
			t.Errorf("alert without a rule ID: %+v", alert)
		}
	}
}

// Standalone journalctl --rotate is routine log maintenance and must not fire
// proc_creation_lnx_clear_syslog.yml (3fcc9b35-39e4-44c0-a2ad-9e82b6902b31).
// Destructive vacuuming and syslog removal must still be detected.
func TestSigma_ClearSyslogJournalctlRotate(t *testing.T) {
	path := filepath.Join("..", "..", "..", "rules", "sigma", "linux", "process_creation", "proc_creation_lnx_clear_syslog.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read rule: %v", err)
	}
	engine := engineWith(t, parseRule(t, string(data)))

	tests := []struct {
		name      string
		image     string
		cmdLine   string
		wantMatch bool
	}{
		{
			name:      "standalone journalctl rotate is benign",
			image:     "/usr/bin/journalctl",
			cmdLine:   "journalctl --rotate",
			wantMatch: false,
		},
		{
			name:      "journalctl rotate with full path is benign",
			image:     "/usr/bin/journalctl",
			cmdLine:   "/usr/bin/journalctl --rotate",
			wantMatch: false,
		},
		{
			name:      "journalctl vacuum-time",
			image:     "/usr/bin/journalctl",
			cmdLine:   "journalctl --vacuum-time=1s",
			wantMatch: true,
		},
		{
			name:      "journalctl vacuum-size",
			image:     "/usr/bin/journalctl",
			cmdLine:   "journalctl --vacuum-size=1M",
			wantMatch: true,
		},
		{
			name:      "journalctl rotate and vacuum-time together",
			image:     "/usr/bin/journalctl",
			cmdLine:   "journalctl --rotate --vacuum-time=1s",
			wantMatch: true,
		},
		{
			name:      "journalctl rotate chained with vacuum",
			image:     "/bin/sh",
			cmdLine:   "journalctl --rotate && journalctl --vacuum-time=1s",
			wantMatch: true,
		},
		{
			name:      "rm syslog",
			image:     "/usr/bin/rm",
			cmdLine:   "rm -f /var/log/syslog",
			wantMatch: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := processEvent(filepath.Base(tt.image), tt.image, tt.cmdLine, "/usr/sbin/cron")
			alerts, err := engine.EvaluateEvent(context.Background(), ev, "linux")
			if err != nil {
				t.Fatalf("EvaluateEvent: %v", err)
			}
			gotMatch := len(alerts) > 0
			if gotMatch != tt.wantMatch {
				t.Errorf("%q: match = %v (alerts=%v), want %v", tt.cmdLine, gotMatch, alertIDs(alerts), tt.wantMatch)
			}
		})
	}
}
