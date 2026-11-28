package pipeline

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	pb "sentinel/pkg/common"
)

func procEvent(name, path, parent string) *NormalizedEvent {
	return &NormalizedEvent{Type: EventTypeProcess, EnrichedData: map[string]interface{}{}, Process: &ProcessInfo{
		Name: name, Path: path, ParentName: parent, PID: 1000,
	}}
}

func netEvent(process, dst string, port int) *NormalizedEvent {
	return &NormalizedEvent{Type: EventTypeNetwork, EnrichedData: map[string]interface{}{}, Network: &NetworkInfo{
		Protocol: "tcp", DstIP: dst, DstPort: port, ProcessName: process, PID: 1000,
	}}
}

func hasFactor(factors []ScoreFactor, name string) bool {
	for _, f := range factors {
		if f.Name == name {
			return true
		}
	}
	return false
}

// Ordinary activity must score zero: the scorer is only allowed to react to
// facts that are really in the event.
func TestScorer_OrdinaryEventsScoreZero(t *testing.T) {
	s := &DefaultScorer{}
	tests := map[string]*NormalizedEvent{
		"browser":                procEvent("chrome.exe", `C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Program Files\Google\Chrome\Application\chrome.exe`),
		"shell from explorer":    procEvent("cmd.exe", `C:\Windows\System32\cmd.exe`, `C:\Windows\explorer.exe`),
		"powershell from system": procEvent("powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Windows\explorer.exe`),
		"taskhostw":              procEvent("taskhostw.exe", `C:\Windows\System32\taskhostw.exe`, `C:\Windows\System32\svchost.exe`),
		"linux daemon":           procEvent("sshd", "/usr/sbin/sshd", "systemd"),
		"app in Program Files":   procEvent("app.exe", `C:\Program Files\Vendor\app.exe`, `C:\Windows\explorer.exe`),
		"https from browser":     netEvent("chrome.exe", "142.250.191.14", 443),
		"unknown process name":   {Type: EventTypeProcess, EnrichedData: map[string]interface{}{}, Process: &ProcessInfo{PID: 1}},
	}
	for name, event := range tests {
		score, factors := s.CalculateScore(event)
		if score != 0 || len(factors) != 0 {
			t.Errorf("%s: score = %d with factors %v, want 0 with no factors", name, score, factors)
		}
	}
}

func TestScorer_Factors(t *testing.T) {
	s := &DefaultScorer{}
	tests := []struct {
		name       string
		event      *NormalizedEvent
		wantScore  int
		wantFactor string
	}{
		{"svchost outside Windows", procEvent("svchost.exe", `C:\ProgramData\svchost.exe`, "explorer.exe"), 50, "system_binary_outside_system_dir"},
		{"explorer in user profile", procEvent("explorer.exe", `C:\Users\bob\explorer.exe`, "explorer.exe"), 50, "system_binary_outside_system_dir"},
		{"lookalike svch0st", procEvent("svch0st.exe", `C:\Program Files\x\svch0st.exe`, "x.exe"), 50, "lookalike_system_binary_name"},
		{"lookalike with extra char", procEvent("rundll33.exe", `C:\Program Files\x\rundll33.exe`, "x.exe"), 50, "lookalike_system_binary_name"},
		{"lookalike trailing space", procEvent("svchost .exe", `C:\x\svchost .exe`, "x.exe"), 50, "lookalike_system_binary_name"},
		{"credential tool", procEvent("mimikatz.exe", `C:\Tools\mimikatz.exe`, "cmd.exe"), 40, "credential_theft_tool"},
		{"execution from temp", procEvent("setup.exe", `C:\Users\bob\AppData\Local\Temp\setup.exe`, "x.exe"), 25, "execution_from_user_writable_dir"},
		{"linux from tmp", procEvent("x", "/tmp/x", "bash"), 25, "execution_from_user_writable_dir"},
		{"linux sshd outside system dirs", procEvent("sshd", "/home/bob/sshd", "bash"), 50, "system_binary_outside_system_dir"},
		{"office to powershell", procEvent("powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`), 35, "office_to_script_interpreter"},
		{"svch0st in temp", procEvent("svch0st.exe", `C:\Users\bob\AppData\Local\Temp\svch0st.exe`, "x.exe"), 75, "lookalike_system_binary_name"},
		{"interpreter network", netEvent("powershell.exe", "203.0.113.7", 443), 25, "script_interpreter_network"},
		{"interpreter to C2 port", netEvent("powershell.exe", "203.0.113.7", 4444), 40, "commonly_abused_port"},
		{"C2 port only", netEvent("unknown.exe", "203.0.113.7", 4444), 15, "commonly_abused_port"},
		{"private destination", netEvent("x.exe", "10.0.0.5", 4444), 5, "private_destination"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score, factors := s.CalculateScore(tt.event)
			if score != tt.wantScore {
				t.Errorf("score = %d (factors %v), want %d", score, factors, tt.wantScore)
			}
			if !hasFactor(factors, tt.wantFactor) {
				t.Errorf("missing factor %q in %v", tt.wantFactor, factors)
			}
			for _, f := range factors {
				if f.Detail == "" {
					t.Errorf("factor %q has no explanation", f.Name)
				}
			}
		})
	}
}

func TestScorer_PathSeparatorsDoNotMatter(t *testing.T) {
	scorer := &DefaultScorer{}

	// A Windows path written with forward slashes must be recognized as a
	// system directory and as a temporary directory.
	score, factors := scorer.CalculateScore(procEvent("svchost.exe", `C:/Windows/System32/svchost.exe`, `C:\Windows\System32\services.exe`))
	if score != 0 {
		t.Errorf("legitimate svchost with forward slashes scored %d (%v)", score, factors)
	}

	score, factors = scorer.CalculateScore(procEvent("svch0st.exe", `C:/Temp/svch0st.exe`, "cmd.exe"))
	if score != 75 || !hasFactor(factors, "lookalike_system_binary_name") || !hasFactor(factors, "execution_from_user_writable_dir") {
		t.Errorf("svch0st in C:/Temp scored %d (%v), want 75 with lookalike and temp factors", score, factors)
	}
}

func TestScorer_PrivateDestinationAloneStaysAtZero(t *testing.T) {
	score, _ := (&DefaultScorer{}).CalculateScore(netEvent("chrome.exe", "192.168.1.1", 443))
	if score != 0 {
		t.Fatalf("score = %d, want it floored at 0", score)
	}
}

func TestIsLookalikeSystemBinary(t *testing.T) {
	lookalikes := []string{"svch0st", "expl0rer", "lssas", "svchost1", "explorers", "csrsss"}
	for _, name := range lookalikes {
		if !isLookalikeSystemBinary(name) {
			t.Errorf("%q should be flagged as a lookalike", name)
		}
	}
	legit := []string{"taskhostw", "svchost", "chrome", "firefox", "setup", "installer", "update", "runtime", "search", "service", "explorership"}
	for _, name := range legit {
		if isLookalikeSystemBinary(name) {
			t.Errorf("%q must not be flagged as a lookalike", name)
		}
	}
}

// Regression test for the defect that made the server blind: normalization
// dropped every field of the event, so the score was always 0.
func TestProcessEvent_KeepsTheFieldsOfTheEvent(t *testing.T) {
	p := NewPipeline(nil)
	ctx := context.Background()

	raw := EventFromProto(&pb.Event{
		EventId: "e1", HostId: "host-A", EventType: pb.EventType_EVENT_TYPE_PROCESS, Timestamp: time.Now().Unix(),
		EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
			Pid: 4242, Name: "mimikatz.exe", Path: `C:\Users\bob\AppData\Local\Temp\mimikatz.exe`,
			CommandLine: `mimikatz.exe "sekurlsa::logonpasswords" "exit"`, ParentName: "cmd.exe", ParentPid: 77,
			User: `CONTOSO\bob`, Hash: "abc", SessionId: 3,
		}},
	})
	normalized, dup, err := p.ProcessEvent(ctx, raw)
	if err != nil || dup {
		t.Fatalf("ProcessEvent: dup=%v err=%v", dup, err)
	}
	if normalized.Process == nil {
		t.Fatal("the process was dropped by normalization")
	}
	if normalized.Type != EventTypeProcess || normalized.HostID != "host-A" ||
		normalized.Process.Name != "mimikatz.exe" || normalized.Process.PID != 4242 ||
		normalized.Process.CommandLine != `mimikatz.exe "sekurlsa::logonpasswords" "exit"` ||
		normalized.Process.User != `CONTOSO\bob` || normalized.Process.ParentName != "cmd.exe" ||
		normalized.Process.PPID != 77 || normalized.Process.Hash != "abc" || normalized.Process.SessionID != 3 {
		t.Fatalf("normalized process = %+v", normalized.Process)
	}
	// credential theft tool (+40) + execution from temp (+25)
	if normalized.Score != 65 || !p.ShouldAlert(normalized) {
		t.Fatalf("score = %d (factors %+v), want 65 and an alert", normalized.Score, normalized.Factors)
	}

	raw = EventFromProto(&pb.Event{
		EventId: "e2", HostId: "host-A", EventType: pb.EventType_EVENT_TYPE_NETWORK, Timestamp: time.Now().Unix(),
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol: "tcp", LocalAddress: "10.0.0.5", LocalPort: 49152, RemoteAddress: "203.0.113.7",
			RemotePort: 4444, State: "ESTABLISHED", Pid: 4242, ProcessName: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		}},
	})
	normalized, dup, err = p.ProcessEvent(ctx, raw)
	if err != nil || dup {
		t.Fatalf("ProcessEvent: dup=%v err=%v", dup, err)
	}
	if normalized.Network == nil || normalized.Network.DstIP != "203.0.113.7" || normalized.Network.DstPort != 4444 ||
		normalized.Network.SrcIP != "10.0.0.5" || normalized.Network.SrcPort != 49152 || normalized.Network.PID != 4242 {
		t.Fatalf("normalized network = %+v", normalized.Network)
	}
	// script interpreter (+25) + abused port (+15)
	if normalized.Score != 40 || p.ShouldAlert(normalized) {
		t.Fatalf("score = %d (factors %+v), want 40 and no alert", normalized.Score, normalized.Factors)
	}
}

func TestEventFromProto_TypeNames(t *testing.T) {
	raw := EventFromProto(&pb.Event{EventType: pb.EventType_EVENT_TYPE_PROCESS, EventData: &pb.Event_Process{Process: &pb.ProcessEvent{}}})
	if raw.Type != EventTypeProcess {
		t.Fatalf("Type = %q, want %q", raw.Type, EventTypeProcess)
	}
	raw = EventFromProto(&pb.Event{EventType: pb.EventType_EVENT_TYPE_NETWORK, EventData: &pb.Event_Network{Network: &pb.NetworkEvent{}}})
	if raw.Type != EventTypeNetwork {
		t.Fatalf("Type = %q, want %q", raw.Type, EventTypeNetwork)
	}
	raw = EventFromProto(&pb.Event{EventType: pb.EventType_EVENT_TYPE_RESOURCE, EventData: &pb.Event_Resource{Resource: &pb.ResourceEvent{}}})
	if raw.Type != "EVENT_TYPE_RESOURCE" || raw.HostID == "" && raw.Timestamp.IsZero() {
		t.Fatalf("unsupported kinds must stay distinguishable: %+v", raw)
	}
}

func TestPipeline_ThresholdsAndSeverity(t *testing.T) {
	p := NewPipeline(nil)
	for _, tt := range []struct {
		score    int
		alert    bool
		severity string
	}{
		{0, false, "low"}, {49, false, "low"}, {50, true, "medium"}, {79, true, "medium"}, {80, true, "high"}, {94, true, "high"}, {95, true, "critical"},
	} {
		event := &NormalizedEvent{Score: tt.score}
		if p.ShouldAlert(event) != tt.alert || p.SeverityFor(tt.score) != tt.severity {
			t.Errorf("score %d: alert=%v severity=%q, want %v %q", tt.score, p.ShouldAlert(event), p.SeverityFor(tt.score), tt.alert, tt.severity)
		}
	}
}

func TestPipeline_CountsDuplicates(t *testing.T) {
	p := NewPipeline(nil)
	ctx := context.Background()
	raw := &RawEvent{Type: EventTypeProcess, HostID: "h", ProcessID: 5, ProcessName: "cmd.exe"}

	if _, dup, _ := p.ProcessEvent(ctx, raw); dup {
		t.Fatal("first event reported as duplicate")
	}
	if _, dup, _ := p.ProcessEvent(ctx, raw); !dup {
		t.Fatal("identical event within the window must be a duplicate")
	}
	stats := p.GetStats()
	if stats.Processed != 2 || stats.Duplicates != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

// Every agent stream runs the pipeline from its own goroutine. This used to
// be a fatal "concurrent map writes" crash as soon as two agents reported at
// the same time.
func TestPipeline_ConcurrentStreams(t *testing.T) {
	p := NewPipeline(nil)
	ctx := context.Background()

	var wg sync.WaitGroup
	for stream := 0; stream < 16; stream++ {
		wg.Add(1)
		go func(stream int) {
			defer wg.Done()
			host := fmt.Sprintf("host-%d", stream)
			for i := 0; i < 300; i++ {
				var raw *RawEvent
				if i%2 == 0 {
					raw = &RawEvent{Type: EventTypeProcess, HostID: host, ProcessID: i, ProcessName: fmt.Sprintf("app%d.exe", i%7)}
				} else {
					raw = &RawEvent{Type: EventTypeNetwork, HostID: host, ProcessID: i, DstIP: "10.0.0.1", DstPort: 443, Protocol: "tcp"}
				}
				if _, _, err := p.ProcessEvent(ctx, raw); err != nil {
					t.Errorf("ProcessEvent: %v", err)
					return
				}
			}
		}(stream)
	}
	wg.Wait()

	if got := p.GetStats().Processed; got != 16*300 {
		t.Fatalf("processed %d events, want %d", got, 16*300)
	}
}

func TestIsPrivateIP(t *testing.T) {
	private := []string{"10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "169.254.1.1", "fe80::1", "fd00::1", "::1"}
	public := []string{"8.8.8.8", "1.1.1.1", "142.250.191.14", "2606:4700::1111", "not-an-ip", ""}
	for _, ip := range private {
		if !IsPrivateIP(ip) {
			t.Errorf("IsPrivateIP(%q) = false", ip)
		}
	}
	for _, ip := range public {
		if IsPrivateIP(ip) {
			t.Errorf("IsPrivateIP(%q) = true", ip)
		}
	}
}
