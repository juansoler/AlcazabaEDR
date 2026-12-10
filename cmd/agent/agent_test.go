package main

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"sentinel/pkg/agent/collectors"
	pb "sentinel/pkg/common"
)

// redirectState points the agent state (identity, quarantine, allowlist) at a
// temporary directory so tests never touch the real one.
func redirectState(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	previous := stateDirectory
	stateDirectory = func() string { return dir }
	globalState.mu.Lock()
	prevQuarantine := globalState.quarantine
	globalState.quarantine = nil
	globalState.mu.Unlock()
	t.Cleanup(func() {
		stateDirectory = previous
		globalState.mu.Lock()
		globalState.quarantine = prevQuarantine
		globalState.mu.Unlock()
	})
	t.Setenv("SENTINEL_AGENT_ID_FILE", filepath.Join(dir, "agent.id"))
	return dir
}

func TestSlugifyHostname(t *testing.T) {
	tests := map[string]string{
		"DESKTOP-ABC123": "desktop-abc123",
		"my host":        "my-host",
		"srv///db::01":   "srv-db-01",
		"-leading-":      "leading",
		"":               "host",
		"<<<":            "host",
		"Über-Server":    "ber-server",
		"a-very-long-hostname-that-exceeds-the-limit": "a-very-long-hostname-tha",
	}
	for in, want := range tests {
		if got := slugifyHostname(in); got != want {
			t.Errorf("slugifyHostname(%q) = %q, want %q", in, got, want)
		}
	}
}

// An agent ID is the slug of the hostname plus 12 random hex characters.
var agentIDFormat = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*-[0-9a-f]{12}$`)

func TestLoadAgentID_IsStableAcrossRestarts(t *testing.T) {
	redirectState(t)

	first := loadAgentID()
	if !agentIDFormat.MatchString(first) {
		t.Fatalf("unexpected agent ID format: %q", first)
	}

	// A later start (new process, same disk) must reuse the same identity.
	for i := 0; i < 3; i++ {
		if again := loadAgentID(); again != first {
			t.Fatalf("agent ID changed between starts: %q -> %q", first, again)
		}
	}

	// A corrupted file is replaced instead of being trusted.
	if err := os.WriteFile(agentIDFile(), []byte("../../etc/passwd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadAgentID(); !agentIDFormat.MatchString(got) {
		t.Fatalf("corrupted agent ID not regenerated: %q", got)
	}
}

func TestLoadAgentID_UniquePerAgent(t *testing.T) {
	redirectState(t)

	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		os.Remove(agentIDFile())
		id := loadAgentID()
		if seen[id] {
			t.Fatalf("agent ID %q generated twice", id)
		}
		seen[id] = true
	}
}

func TestLoadAgentID_EnvironmentOverride(t *testing.T) {
	redirectState(t)

	t.Setenv("SENTINEL_AGENT_ID", "Custom-ID-42")
	if got := loadAgentID(); got != "custom-id-42" {
		t.Fatalf("loadAgentID = %q, want the environment override", got)
	}

	t.Setenv("SENTINEL_AGENT_ID", "not valid!")
	os.Remove(agentIDFile())
	if got := loadAgentID(); !agentIDFormat.MatchString(got) {
		t.Fatalf("invalid override accepted: %q", got)
	}
}

func TestLoadTransportCredentials_NeverDegradesSilently(t *testing.T) {
	t.Setenv("SENTINEL_CERT_DIR", t.TempDir()) // no certificates here
	t.Setenv("SENTINEL_INSECURE", "")

	// Without an explicit opt-in, missing certificates are an error...
	creds, err := loadTransportCredentials()
	if err == nil {
		t.Fatalf("expected an error for missing certificates, got %T", creds)
	}

	// ...and insecure mode only exists behind the explicit switch.
	t.Setenv("SENTINEL_INSECURE", "true")
	creds, err = loadTransportCredentials()
	if err != nil {
		t.Fatalf("SENTINEL_INSECURE=true must yield insecure credentials: %v", err)
	}
	if strings.Contains(strings.ToLower(creds.Info().SecurityProtocol), "tls") {
		t.Fatalf("SENTINEL_INSECURE=true must not use TLS: %+v", creds.Info())
	}
}

func TestExecuteAction_ValidatesBeforeRunning(t *testing.T) {
	redirectState(t)
	params := func(v string) []byte { return []byte(`{"target_id":"` + v + `"}`) }

	tests := []struct {
		name   string
		action *pb.Action
		wantOK bool
		want   string
	}{
		{"reboot is not implemented", &pb.Action{ActionType: "reboot", Parameters: params("host")}, false, "unsupported"},
		{"unknown type", &pb.Action{ActionType: "format-disk"}, false, "unsupported"},
		{"missing target", &pb.Action{ActionType: "terminate", Parameters: []byte(`{"target_id":"  "}`)}, false, "missing target_id"},
		{"invalid json", &pb.Action{ActionType: "kill", Parameters: []byte(`{`)}, false, "invalid parameters"},
		{"nil action", nil, false, "empty action"},
		{"dry run never executes", &pb.Action{ActionType: "kill", Parameters: params("999999"), DryRun: true}, true, "dry run"},
		{"relative quarantine path", &pb.Action{ActionType: "quarantine", Parameters: params("evil.exe")}, false, "absolute local path"},
		{"block needs an IP", &pb.Action{ActionType: "block", Parameters: params("evil.example.com")}, false, "IP address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := executeAction(tt.action)
			if got.Success != tt.wantOK || !strings.Contains(got.Message, tt.want) {
				t.Fatalf("executeAction = %+v, want success=%v containing %q", got, tt.wantOK, tt.want)
			}
		})
	}
}

func TestTerminateProcess_RefusesSelfAndInvalidInput(t *testing.T) {
	redirectState(t)

	for _, target := range []string{strconv.Itoa(os.Getpid()), "0", "abc", "-3"} {
		if got := terminateProcess(target); got.Success {
			t.Fatalf("terminateProcess(%q) must be refused, got %+v", target, got)
		}
	}
}

func TestQuarantineFile_MovesFileAndKeepsContent(t *testing.T) {
	dir := redirectState(t)

	src := filepath.Join(t.TempDir(), "payload.exe")
	if err := os.WriteFile(src, []byte("malicious bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := quarantineFile(src)
	if !got.Success {
		t.Fatalf("quarantine failed: %s", got.Message)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("original file still present: %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(dir, "quarantine"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("quarantine directory: %v %v", entries, err)
	}
	if !strings.HasSuffix(entries[0].Name(), "payload.exe.quarantine") {
		t.Errorf("quarantined name = %q, want the .quarantine suffix", entries[0].Name())
	}
	// Quarantined files are made unreadable on purpose (chmod 0 on Linux);
	// restoring read access is what a restore does before moving them back.
	_ = os.Chmod(filepath.Join(dir, "quarantine", entries[0].Name()), 0o600)
	data, err := os.ReadFile(filepath.Join(dir, "quarantine", entries[0].Name()))
	if err != nil || string(data) != "malicious bytes" {
		t.Errorf("quarantined content = %q %v", data, err)
	}

	// Re-quarantining an already-quarantined path is idempotent and returns its metadata.
	again := quarantineFile(src)
	if !again.Success || !strings.Contains(again.Message, "already quarantined") {
		t.Fatalf("repeat quarantine of %s = %+v, want idempotent success", src, again)
	}

	// A directory and a genuinely missing file are refused, never "quarantined".
	if got := quarantineFile(t.TempDir()); got.Success {
		t.Error("a directory must not be quarantined")
	}
	if got := quarantineFile(filepath.Join(t.TempDir(), "missing.exe")); got.Success {
		t.Error("a missing file must not be reported as quarantined")
	}
}

func TestAddToAllowlist(t *testing.T) {
	dir := redirectState(t)

	if got := addToAllowlist(`C:\Tools\app.exe`); !got.Success {
		t.Fatalf("first add failed: %s", got.Message)
	}
	if got := addToAllowlist(`C:\Tools\app.exe`); !got.Success || !strings.Contains(got.Message, "already") {
		t.Fatalf("second add = %+v, want an idempotent no-op", got)
	}

	data, err := os.ReadFile(filepath.Join(dir, "allowlist", "allowlist.txt"))
	if err != nil || strings.Count(string(data), `C:\Tools\app.exe`) != 1 {
		t.Fatalf("allowlist file = %q %v", data, err)
	}
}

func TestBuildEvent(t *testing.T) {
	proc, ok := buildEvent("host-1", &collectors.ProcessData{
		ID: 42, PPID: 7, Name: "cmd.exe", Path: `C:\Windows\System32\cmd.exe`,
		CommandLine: `cmd.exe /c whoami`, Username: `CONTOSO\bob`, ParentName: `C:\Windows\explorer.exe`,
		ParentPath: `C:\Windows\explorer.exe`,
		ParentID:   7, SessionID: 3, Hash: "abc",
	})
	if !ok {
		t.Fatal("process event not built")
	}
	p := proc.GetProcess()
	if proc.HostId != "host-1" || proc.EventType != pb.EventType_EVENT_TYPE_PROCESS ||
		p.Pid != 42 || p.ParentPid != 7 || p.Name != "cmd.exe" || p.Path != `C:\Windows\System32\cmd.exe` ||
		p.CommandLine != `cmd.exe /c whoami` || p.User != `CONTOSO\bob` || p.ParentName != `C:\Windows\explorer.exe` ||
		p.ParentPath != `C:\Windows\explorer.exe` ||
		p.Hash != "abc" || p.SessionId != 3 || proc.Timestamp == 0 {
		t.Fatalf("process event = %+v", proc)
	}

	net, ok := buildEvent("host-1", &collectors.NetworkData{
		Protocol: "tcp", LocalAddress: "10.0.0.5", LocalPort: 40000, RemoteAddress: "8.8.8.8", RemotePort: 443,
		State: "ESTABLISHED", PID: 42, ProcessName: "cmd.exe", ProcessPath: `C:\Windows\System32\cmd.exe`,
	})
	if !ok {
		t.Fatal("network event not built")
	}
	n := net.GetNetwork()
	if net.EventType != pb.EventType_EVENT_TYPE_NETWORK || n.LocalPort != 40000 || n.RemoteAddress != "8.8.8.8" ||
		n.RemotePort != 443 || n.Pid != 42 || n.State != "ESTABLISHED" || n.ProcessName != `C:\Windows\System32\cmd.exe` {
		t.Fatalf("network event = %+v", net)
	}

	// Without a path the process name is sent as is.
	ev, _ := buildEvent("h", &collectors.NetworkData{ProcessName: "chrome.exe"})
	if ev.GetNetwork().ProcessName != "chrome.exe" {
		t.Fatalf("network event without path = %+v", ev)
	}

	if _, ok := buildEvent("host-1", "something else"); ok {
		t.Fatal("unknown collector items must be rejected")
	}

	// Event IDs are unique within an agent.
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		ev, _ := buildEvent("host-1", &collectors.ProcessData{ID: i})
		if seen[ev.EventId] {
			t.Fatalf("duplicate event ID %q", ev.EventId)
		}
		seen[ev.EventId] = true
	}
}

func TestPumpEvents_DropsOldestWhenBufferIsFull(t *testing.T) {
	items := make(chan interface{}, 8)
	buffer := make(chan *pb.Event, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		pumpEvents(ctx, items, "host-1", buffer)
	}()

	for i := 0; i < 5; i++ {
		items <- &collectors.ProcessData{ID: 100 + i}
	}
	close(items)
	<-done

	if len(buffer) != 2 {
		t.Fatalf("buffer holds %d events, want it bounded to 2", len(buffer))
	}
	<-buffer
	// The newest event survives; the three oldest were dropped.
	if newest := (<-buffer).GetProcess().Pid; newest != 104 {
		t.Fatalf("newest event PID = %d, want 104 (the last produced)", newest)
	}
}

func TestPumpEvents_StopsWithContext(t *testing.T) {
	items := make(chan interface{})
	buffer := make(chan *pb.Event, 1)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		defer close(done)
		pumpEvents(ctx, items, "host-1", buffer)
	}()
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("pumpEvents did not stop when the context was cancelled")
	}
}

func TestExecuteAction_SysmgmtDryRunAndValidation(t *testing.T) {
	redirectState(t)
	globalState.mu.Lock()
	globalState.hostID = "host-rmm-1"
	globalState.mu.Unlock()

	newActions := []string{
		"system_resources",
		"software_install",
		"software_update",
		"software_uninstall",
		"list_services",
		"service_control",
		"check_os_updates",
		"apply_os_updates",
		"power_control",
	}
	for _, act := range newActions {
		res := executeAction(&pb.Action{ActionType: act, DryRun: true})
		if !res.Success || !strings.Contains(res.Message, "dry run") {
			t.Errorf("dry_run %s failed: %+v", act, res)
		}
	}

	// Missing software payload must fail
	if res := executeAction(&pb.Action{ActionType: "software_install"}); res.Success {
		t.Errorf("expected failure for missing software parameters")
	}
	// Protected service stop must fail
	if res := executeAction(&pb.Action{
		ActionType: "service_control",
		Parameters: []byte(`{"service_name":"sentinel-agent","service_action":"stop"}`),
	}); res.Success {
		t.Errorf("expected failure stopping protected service")
	}
}
