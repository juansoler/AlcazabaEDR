package ingest

import (
	"strings"
	"testing"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/pipeline"
)

var receivedAt = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

// knownSHA256 is the SHA-256 of the empty input.
const knownSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func processWireEvent() *pb.Event {
	return &pb.Event{
		EventId: "proc-1", HostId: "host-A", EventType: pb.EventType_EVENT_TYPE_PROCESS,
		Timestamp: receivedAt.Add(-time.Minute).Unix(),
		EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
			Pid: 4242, Name: "mimikatz.exe", Path: `C:\Users\bob\AppData\Local\Temp\mimikatz.exe`,
			CommandLine: `mimikatz.exe "sekurlsa::logonpasswords" "exit"`,
			ParentName:  `C:\Windows\explorer.exe`, ParentPath: `C:\Windows\explorer.exe`,
			ParentPid: 77, User: `CONTOSO\bob`, Hash: knownSHA256, SessionId: 3,
		}},
	}
}

func networkWireEvent() *pb.Event {
	return &pb.Event{
		EventId: "net-1", HostId: "host-A", EventType: pb.EventType_EVENT_TYPE_NETWORK,
		Timestamp: receivedAt.Add(-time.Minute).Unix(),
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol: "tcp", LocalAddress: "10.0.0.5", LocalPort: 49152, RemoteAddress: "203.0.113.7",
			RemotePort: 4444, State: "ESTABLISHED", Pid: 4242,
			ProcessName: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		}},
	}
}

// Every field the agent sent must reach the normalized event unchanged.
func TestNormalizeEvent_ProcessKeepsEveryField(t *testing.T) {
	wire := processWireEvent()
	normalized, err := NormalizeEvent(wire, receivedAt)
	if err != nil {
		t.Fatal(err)
	}
	if normalized.ID != "proc-1" || normalized.HostID != "host-A" || normalized.Type != pipeline.EventTypeProcess ||
		!normalized.Timestamp.Equal(time.Unix(wire.Timestamp, 0).UTC()) {
		t.Fatalf("identity = %+v", normalized)
	}
	p := normalized.Process
	w := wire.GetProcess()
	if p == nil {
		t.Fatal("the process payload was dropped")
	}
	if p.PID != int(w.Pid) || p.PPID != int(w.ParentPid) || p.Name != w.Name || p.Path != w.Path ||
		p.CommandLine != w.CommandLine || p.User != w.User || p.ParentName != w.ParentName ||
		p.ParentPath != w.ParentPath || p.SessionID != int(w.SessionId) {
		t.Fatalf("process = %+v", p)
	}
	if p.Hash != knownSHA256 {
		t.Fatalf("hash = %q, want the SHA-256 exactly as computed", p.Hash)
	}
	if normalized.Network != nil || normalized.Hash != nil {
		t.Fatalf("payloads that were not sent must stay absent: %+v", normalized)
	}
	if len(normalized.EnrichedData) != 0 {
		t.Fatalf("nothing may be invented: EnrichedData = %+v", normalized.EnrichedData)
	}
}

// A SHA-256 the agent really computed must survive normalization byte for
// byte, whatever its case: it is what later gets compared against threat
// intelligence.
func TestNormalizeEvent_KnownSHA256IsPreserved(t *testing.T) {
	digest := "A591A6D40BF420404A011733CFB7B190D62C65BF0BCDA32B57B277D9AD9F146E"
	wire := processWireEvent()
	wire.GetProcess().Hash = " " + digest + " "

	normalized, err := NormalizeEvent(wire, receivedAt)
	if err != nil {
		t.Fatal(err)
	}
	if got := normalized.Process.Hash; got != strings.ToLower(digest) {
		t.Fatalf("hash = %q, want %q", got, strings.ToLower(digest))
	}
}

func TestNormalizeEvent_InvalidHashNeverMatches(t *testing.T) {
	for name, hash := range map[string]string{
		"md5":          "d41d8cd98f00b204e9800998ecf8427e",
		"sha1":         "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		"truncated":    knownSHA256[:32],
		"not hex":      strings.Repeat("z", 64),
		"wrong length": knownSHA256[:63],
	} {
		wire := processWireEvent()
		wire.GetProcess().Hash = hash
		normalized, err := NormalizeEvent(wire, receivedAt)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if normalized.Process.Hash != "" {
			t.Errorf("%s: an invalid hash became %q; it must not be comparable", name, normalized.Process.Hash)
		}
		if normalized.EnrichedData[warnInvalidSHA256] != true {
			t.Errorf("%s: the invalid hash is not reported in EnrichedData %+v", name, normalized.EnrichedData)
		}
	}
}

// Agents that predate parent_path report the path in parent_name; a bare
// name there is not a path and must not become one.
func TestNormalizeEvent_ParentPath(t *testing.T) {
	tests := []struct {
		name               string
		parentName         string
		parentPath         string
		wantName, wantPath string
	}{
		{"new agent", `C:\Windows\explorer.exe`, `C:\Windows\explorer.exe`, `C:\Windows\explorer.exe`, `C:\Windows\explorer.exe`},
		{"old agent, path in name", `C:\Windows\explorer.exe`, "", `C:\Windows\explorer.exe`, `C:\Windows\explorer.exe`},
		{"old agent, linux path", "/usr/bin/sshd", "", "/usr/bin/sshd", "/usr/bin/sshd"},
		{"old agent, bare name", "explorer.exe", "", "explorer.exe", ""},
		{"unknown parent", "", "", "", ""},
		{"explicit path wins over the name", "explorer.exe", `C:\Windows\explorer.exe`, "explorer.exe", `C:\Windows\explorer.exe`},
	}
	for _, tt := range tests {
		wire := processWireEvent()
		wire.GetProcess().ParentName = tt.parentName
		wire.GetProcess().ParentPath = tt.parentPath
		normalized, err := NormalizeEvent(wire, receivedAt)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := normalized.Process; got.ParentName != tt.wantName || got.ParentPath != tt.wantPath {
			t.Errorf("%s: parent = %q / %q, want %q / %q", tt.name, got.ParentName, got.ParentPath, tt.wantName, tt.wantPath)
		}
	}
}

func TestNormalizeEvent_NetworkKeepsEveryField(t *testing.T) {
	wire := networkWireEvent()
	normalized, err := NormalizeEvent(wire, receivedAt)
	if err != nil {
		t.Fatal(err)
	}
	n := normalized.Network
	w := wire.GetNetwork()
	if normalized.Type != pipeline.EventTypeNetwork || n == nil {
		t.Fatalf("network payload = %+v", normalized)
	}
	if n.Protocol != w.Protocol || n.SrcIP != w.LocalAddress || n.SrcPort != int(w.LocalPort) ||
		n.DstIP != w.RemoteAddress || n.DstPort != int(w.RemotePort) || n.State != w.State ||
		n.ProcessName != w.ProcessName || n.PID != int(w.Pid) {
		t.Fatalf("network = %+v", n)
	}
	if n.SrcAddr.String() != "10.0.0.5" || n.DstAddr.String() != "203.0.113.7" {
		t.Fatalf("parsed addresses = %v / %v", n.SrcAddr, n.DstAddr)
	}
	if len(normalized.EnrichedData) != 0 {
		t.Fatalf("nothing may be invented: EnrichedData = %+v", normalized.EnrichedData)
	}
}

func TestNormalizeEvent_AddressesAreCanonical(t *testing.T) {
	tests := []struct {
		name          string
		reported      string
		wantAddr      string
		wantIP        string
		wantInvalidIP bool
	}{
		{"IPv4", "203.0.113.7", "203.0.113.7", "203.0.113.7", false},
		{"IPv4-mapped IPv6", "::ffff:203.0.113.7", "203.0.113.7", "::ffff:203.0.113.7", false},
		{"IPv6", "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1", "2001:0DB8:0000:0000:0000:0000:0000:0001", false},
		{"IPv6 with port", "[2001:db8::1]:443", "", "[2001:db8::1]:443", true},
		{"hostname", "example.com", "", "example.com", true},
		{"garbage", "not-an-ip", "", "not-an-ip", true},
	}
	for _, tt := range tests {
		wire := networkWireEvent()
		wire.GetNetwork().RemoteAddress = tt.reported
		normalized, err := NormalizeEvent(wire, receivedAt)
		if err != nil {
			t.Fatalf("%s: an unusable address must not discard the event: %v", tt.name, err)
		}
		n := normalized.Network
		// The reported text is kept as sent; the parsed address is either
		// the canonical form or invalid.
		if n.DstIP != tt.wantIP {
			t.Errorf("%s: DstIP = %q, want the reported %q", tt.name, n.DstIP, tt.wantIP)
		}
		if tt.wantAddr == "" {
			if n.DstAddr.IsValid() {
				t.Errorf("%s: %q was accepted as the address %v", tt.name, tt.reported, n.DstAddr)
			}
		} else if n.DstAddr.String() != tt.wantAddr {
			t.Errorf("%s: DstAddr = %q, want %q", tt.name, n.DstAddr.String(), tt.wantAddr)
		}
		if warned := normalized.EnrichedData[warnInvalidIP] == true; warned != tt.wantInvalidIP {
			t.Errorf("%s: invalid_ip warning = %v, want %v", tt.name, warned, tt.wantInvalidIP)
		}
	}
}

func TestNormalizeEvent_HashEvent(t *testing.T) {
	wire := &pb.Event{
		EventId: "hash-1", HostId: "host-A", EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: receivedAt.Add(-time.Minute).Unix(),
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath: `C:\Temp\tool.exe`, Sha256: strings.ToUpper(knownSHA256), Sha1: "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
			Md5: "D41D8CD98F00B204E9800998ECF8427E", FileSize: 1234, ProcessName: "tool.exe", Pid: 9,
		}},
	}
	normalized, err := NormalizeEvent(wire, receivedAt)
	if err != nil {
		t.Fatal(err)
	}
	h := normalized.Hash
	if normalized.Type != pipeline.EventTypeHash || h == nil {
		t.Fatalf("hash payload = %+v", normalized)
	}
	if h.FilePath != `C:\Temp\tool.exe` || h.SHA256 != knownSHA256 || h.FileSize != 1234 ||
		h.ProcessName != "tool.exe" || h.PID != 9 {
		t.Fatalf("hash = %+v", h)
	}
	if h.SHA1 != "da39a3ee5e6b4b0d3255bfef95601890afd80709" || h.MD5 != "d41d8cd98f00b204e9800998ecf8427e" {
		t.Fatalf("legacy digests must be lower-cased and valid: %+v", h)
	}
	if len(normalized.EnrichedData) != 0 {
		t.Fatalf("nothing may be invented: EnrichedData = %+v", normalized.EnrichedData)
	}
}

// The type is translated explicitly: never the name of the wire enum.
func TestNormalizeEvent_TypesAreTranslated(t *testing.T) {
	const ts = 1_700_000_000
	tests := []struct {
		name     string
		declared pb.EventType
		payload  interface{}
		want     pipeline.EventType
	}{
		{"process", pb.EventType_EVENT_TYPE_PROCESS, &pb.Event_Process{Process: &pb.ProcessEvent{}}, pipeline.EventTypeProcess},
		{"network", pb.EventType_EVENT_TYPE_NETWORK, &pb.Event_Network{Network: &pb.NetworkEvent{}}, pipeline.EventTypeNetwork},
		{"resource", pb.EventType_EVENT_TYPE_RESOURCE, &pb.Event_Resource{Resource: &pb.ResourceEvent{}}, pipeline.EventTypeResource},
		{"hash", pb.EventType_EVENT_TYPE_HASH, &pb.Event_Hash{Hash: &pb.HashEvent{}}, pipeline.EventTypeHash},
		// The payload is the authority when the agent left the enum unset.
		{"network without declared type", pb.EventType_EVENT_TYPE_UNSPECIFIED, &pb.Event_Network{Network: &pb.NetworkEvent{}}, pipeline.EventTypeNetwork},
	}
	for _, tt := range tests {
		event := &pb.Event{EventId: "e", HostId: "host-A", EventType: tt.declared, Timestamp: ts}
		switch payload := tt.payload.(type) {
		case *pb.Event_Process:
			event.EventData = payload
		case *pb.Event_Network:
			event.EventData = payload
		case *pb.Event_Resource:
			event.EventData = payload
		case *pb.Event_Hash:
			event.EventData = payload
		}
		normalized, err := NormalizeEvent(event, time.Unix(ts, 0).Add(time.Hour))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if normalized.Type != tt.want || strings.HasPrefix(string(normalized.Type), "EVENT_TYPE") {
			t.Errorf("%s: Type = %q, want %q", tt.name, normalized.Type, tt.want)
		}
	}
}

func TestNormalizeEvent_RejectsMalformedEvents(t *testing.T) {
	valid := func() *pb.Event {
		return &pb.Event{
			EventId: "e-1", HostId: "host-A", EventType: pb.EventType_EVENT_TYPE_PROCESS,
			Timestamp: receivedAt.Add(-time.Second).Unix(),
			EventData: &pb.Event_Process{Process: &pb.ProcessEvent{Name: "cmd.exe"}},
		}
	}

	tests := map[string]func(*pb.Event){
		"no event_id":             func(e *pb.Event) { e.EventId = "  " },
		"event_id too long":       func(e *pb.Event) { e.EventId = strings.Repeat("x", maxEventIDLength+1) },
		"no host_id":              func(e *pb.Event) { e.HostId = "" },
		"host_id too long":        func(e *pb.Event) { e.HostId = strings.Repeat("x", maxHostIDLength+1) },
		"zero timestamp":          func(e *pb.Event) { e.Timestamp = 0 },
		"negative timestamp":      func(e *pb.Event) { e.Timestamp = -1 },
		"timestamp in the future": func(e *pb.Event) { e.Timestamp = receivedAt.Add(maxTimestampSkew + time.Second).Unix() },
		"no payload":              func(e *pb.Event) { e.EventData = nil },
		"empty process payload":   func(e *pb.Event) { e.EventData = &pb.Event_Process{} },
		"empty network payload":   func(e *pb.Event) { e.EventData = &pb.Event_Network{} },
		"type contradicts payload": func(e *pb.Event) {
			e.EventType = pb.EventType_EVENT_TYPE_NETWORK
		},
	}
	for name, mutate := range tests {
		event := valid()
		mutate(event)
		if normalized, err := NormalizeEvent(event, receivedAt); err == nil || normalized != nil {
			t.Errorf("%s: accepted as %+v (err %v)", name, normalized, err)
		}
	}

	if _, err := NormalizeEvent(nil, receivedAt); err == nil {
		t.Error("a nil event must be rejected")
	}
	if _, err := NormalizeEvent(valid(), time.Time{}); err == nil {
		t.Error("the caller must provide the reception time")
	}

	// A timestamp inside the tolerated skew is accepted: agent clocks are
	// never exact.
	event := valid()
	event.Timestamp = receivedAt.Add(time.Minute).Unix()
	if _, err := NormalizeEvent(event, receivedAt); err != nil {
		t.Errorf("a timestamp %s ahead was rejected: %v", time.Minute, err)
	}
}
