package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// drainCollect runs one collect() pass and returns the events it produced.
func drainCollect(t *testing.T, collect func(ctx context.Context, ch chan<- interface{})) []interface{} {
	t.Helper()
	ch := make(chan interface{}, 256)
	collect(context.Background(), ch)
	close(ch)

	var got []interface{}
	for e := range ch {
		got = append(got, e)
	}
	return got
}

func TestProcessCollector_ReportsOnlyNewProcesses(t *testing.T) {
	c := NewProcessCollector()

	var snapshots [][]ProcessEntry
	c.snap = func() ([]ProcessEntry, error) { return snapshots[0], nil }
	c.describe = func(p ProcessEntry, byPID map[uint32]ProcessEntry, baseline bool) *ProcessData {
		return newProcessData(p, byPID, baseline)
	}

	run := func(t *testing.T) []*ProcessData {
		t.Helper()
		var got []*ProcessData
		for _, e := range drainCollect(t, c.collect) {
			got = append(got, e.(*ProcessData))
		}
		sort.Slice(got, func(i, j int) bool { return got[i].ID < got[j].ID })
		return got
	}

	// First snapshot: everything already running is reported once, as baseline.
	snapshots = [][]ProcessEntry{{
		{ProcessID: 10, Name: "a.exe", CreateTime: 100},
		{ProcessID: 20, Name: "b.exe", CreateTime: 101},
	}}
	if got := run(t); len(got) != 2 || !got[0].Baseline || !got[1].Baseline {
		t.Fatalf("first snapshot: want 2 baseline events, got %+v", got)
	}

	// Second snapshot: same processes, nothing is re-sent.
	if got := run(t); len(got) != 0 {
		t.Fatalf("unchanged snapshot: want 0 events, got %d", len(got))
	}

	// Third snapshot: one new process whose parent is still alive.
	snapshots = [][]ProcessEntry{{
		{ProcessID: 10, Name: "a.exe", CreateTime: 100},
		{ProcessID: 30, Name: "c.exe", CreateTime: 105, ParentProcessID: 10},
	}}
	got := run(t)
	if len(got) != 1 || got[0].ID != 30 || got[0].Baseline {
		t.Fatalf("new process: want only PID 30 (not baseline), got %+v", got)
	}
	if got[0].ParentName != "a.exe" || got[0].ParentID != 10 {
		t.Fatalf("parent not resolved: %+v", got[0])
	}

	// A PID that is reused by a younger process is a new process.
	snapshots = [][]ProcessEntry{{
		{ProcessID: 10, Name: "a.exe", CreateTime: 100},
		{ProcessID: 30, Name: "c.exe", CreateTime: 999},
	}}
	if got = run(t); len(got) != 1 || got[0].ID != 30 {
		t.Fatalf("reused PID: want PID 30 again, got %+v", got)
	}
}

func TestProcessCollector_LookupProcessUsesLastSnapshot(t *testing.T) {
	c := NewProcessCollector()
	c.snap = func() ([]ProcessEntry, error) {
		return []ProcessEntry{{ProcessID: 5, Name: "x.exe", ExePath: "/usr/bin/x"}}, nil
	}
	c.describe = func(p ProcessEntry, _ map[uint32]ProcessEntry, _ bool) *ProcessData {
		return newProcessData(p, nil, false)
	}

	drainCollect(t, c.collect)

	name, path, ok := c.LookupProcess(5)
	if !ok || name != "x.exe" || path != "/usr/bin/x" {
		t.Fatalf("LookupProcess = %q %q %v", name, path, ok)
	}
	if _, _, ok := c.LookupProcess(6); ok {
		t.Fatal("unknown PID must not resolve")
	}
}

func TestResolveParent_RejectsRecycledParentPID(t *testing.T) {
	// The candidate parent (PID 5) started after the child (PID 7): the real
	// parent already exited and the PID now belongs to another process.
	byPID := map[uint32]ProcessEntry{
		5: {ProcessID: 5, Name: "other.exe", ExePath: `C:\other.exe`, CreateTime: 200},
	}
	child := ProcessEntry{ProcessID: 7, ParentProcessID: 5, CreateTime: 100}

	if name, path := resolveParent(child, byPID); name != "" || path != "" {
		t.Fatalf("recycled parent PID must not be attributed, got %q %q", name, path)
	}

	parent := byPID[5]
	parent.CreateTime = 50
	byPID[5] = parent
	if name, path := resolveParent(child, byPID); name != "other.exe" || path != `C:\other.exe` {
		t.Fatalf("valid parent not resolved: %q %q", name, path)
	}
}

func TestNewProcessData_PrefersParentPath(t *testing.T) {
	byPID := map[uint32]ProcessEntry{
		2: {ProcessID: 2, Name: "PARENT.EXE", ExePath: `C:\Dir\parent.exe`, CreateTime: 1},
	}
	child := ProcessEntry{ProcessID: 3, ParentProcessID: 2, CreateTime: 5, CommandLine: `child.exe -x`}

	data := newProcessData(child, byPID, false)
	if data.ParentName != `C:\Dir\parent.exe` || data.ParentPath != `C:\Dir\parent.exe` {
		t.Fatalf("parent = %q / %q, want the parent image path", data.ParentName, data.ParentPath)
	}
	if data.CommandLine != `child.exe -x` || data.PPID != 2 {
		t.Fatalf("fields not copied: %+v", data)
	}

	// Without a path the bare parent name is used and the path stays empty:
	// a name must never be presented as a path.
	parent := byPID[2]
	parent.ExePath = ""
	byPID[2] = parent
	if data = newProcessData(child, byPID, false); data.ParentName != "PARENT.EXE" || data.ParentPath != "" {
		t.Fatalf("parent = %q / %q, want the parent name and no path", data.ParentName, data.ParentPath)
	}
}

// The hasher computes the real SHA-256 of a file and changes it when the
// content changes; the cache never serves the digest of a previous content.
func TestHasher(t *testing.T) {
	path := t.TempDir() + "/sample.bin"
	content := []byte("sentinel")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	setModTime := func(unix int64) {
		t.Helper()
		when := time.Unix(unix, 0)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
	}
	setModTime(1_700_000_000)

	h := newHasher(1<<20, 8)
	sum := sha256.Sum256(content)
	want := hex.EncodeToString(sum[:])
	if got := h.SHA256(path); got != want {
		t.Fatalf("SHA256 = %q, want %q", got, want)
	}

	// Same identity: the digest comes from the cache, the file is not read
	// again.
	if got := h.SHA256(path); got != want {
		t.Fatalf("cached SHA256 = %q, want %q", got, want)
	}
	if _, hits, _ := h.stats(); hits != 1 {
		t.Fatalf("hits = %d, want 1 (the second call must not read the file)", hits)
	}

	// New content with a new modification time: a new digest.
	changed := []byte("sentinel-v2")
	if err := os.WriteFile(path, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	setModTime(1_700_000_100)
	sum = sha256.Sum256(changed)
	if want = hex.EncodeToString(sum[:]); h.SHA256(path) != want {
		t.Fatalf("SHA256 after the change = %q, want %q", h.SHA256(path), want)
	}

	// A file that changes while keeping its size must still be re-hashed:
	// the modification time is part of the identity.
	other := []byte("SENTINEL-V2") // same length as "sentinel-v2"
	if err := os.WriteFile(path, other, 0o600); err != nil {
		t.Fatal(err)
	}
	setModTime(1_700_000_200)
	sum = sha256.Sum256(other)
	if want = hex.EncodeToString(sum[:]); h.SHA256(path) != want {
		t.Fatalf("SHA256 after a same-size change = %q, want %q", h.SHA256(path), want)
	}

	// Files above the limit and missing files are not hashed.
	if got := newHasher(2, 8).SHA256(path); got != "" {
		t.Fatalf("files above the size limit must not be hashed, got %q", got)
	}
	if got := h.SHA256(path + ".missing"); got != "" {
		t.Fatalf("missing file must not be hashed, got %q", got)
	}
	if got := h.SHA256(t.TempDir()); got != "" {
		t.Fatalf("directories must not be hashed, got %q", got)
	}
	if _, _, failed := h.stats(); failed == 0 {
		t.Fatal("failures must be counted")
	}
}

func TestHasher_CacheIsBounded(t *testing.T) {
	dir := t.TempDir()
	h := newHasher(1<<20, 4)
	for i := 0; i < 20; i++ {
		path := filepath.Join(dir, fmt.Sprintf("f%d.bin", i))
		if err := os.WriteFile(path, []byte{byte(i)}, 0o600); err != nil {
			t.Fatal(err)
		}
		if h.SHA256(path) == "" {
			t.Fatalf("%s was not hashed", path)
		}
	}
	h.mu.Lock()
	size := len(h.entries)
	h.mu.Unlock()
	if size > 4 {
		t.Fatalf("the cache holds %d entries, the limit is 4", size)
	}
}

func TestEnvDurationAndInt(t *testing.T) {
	t.Setenv("SENTINEL_TEST_DURATION", "750ms")
	t.Setenv("SENTINEL_TEST_INT", "42")
	if got := envDuration("SENTINEL_TEST_DURATION", time.Second); got != 750*time.Millisecond {
		t.Fatalf("envDuration = %s", got)
	}
	if got := envInt("SENTINEL_TEST_INT", 1); got != 42 {
		t.Fatalf("envInt = %d", got)
	}

	t.Setenv("SENTINEL_TEST_DURATION", "garbage")
	t.Setenv("SENTINEL_TEST_INT", "-5")
	if got := envDuration("SENTINEL_TEST_DURATION", time.Second); got != time.Second {
		t.Fatalf("invalid duration must fall back, got %s", got)
	}
	if got := envInt("SENTINEL_TEST_INT", 7); got != 7 {
		t.Fatalf("invalid int must fall back, got %d", got)
	}
	if envDuration("SENTINEL_TEST_UNSET", 3*time.Second) != 3*time.Second {
		t.Fatal("unset duration must fall back")
	}
}

func TestNetworkCollector_ReportsNewAndChangedConnections(t *testing.T) {
	c := NewNetworkCollector()
	var current []*NetworkData
	c.list = func() ([]*NetworkData, error) { return current, nil }

	run := func(t *testing.T) []*NetworkData {
		t.Helper()
		var got []*NetworkData
		for _, e := range drainCollect(t, c.collect) {
			got = append(got, e.(*NetworkData))
		}
		return got
	}

	est := &NetworkData{Protocol: "tcp", LocalAddress: "10.0.0.5", LocalPort: 40000, RemoteAddress: "8.8.8.8", RemotePort: 443, State: "ESTABLISHED", PID: 77}

	current = []*NetworkData{est}
	if got := run(t); len(got) != 1 || got[0].FirstSeen.IsZero() {
		t.Fatalf("first tick: want 1 event with FirstSeen set, got %+v", got)
	}

	current = []*NetworkData{est}
	if got := run(t); len(got) != 0 {
		t.Fatalf("unchanged: want 0 events, got %d", len(got))
	}

	closed := *est
	closed.State = "CLOSE_WAIT"
	current = []*NetworkData{&closed}
	if got := run(t); len(got) != 1 || got[0].State != "CLOSE_WAIT" {
		t.Fatalf("state change: want 1 CLOSE_WAIT event, got %+v", got)
	}

	// The connection disappears and later comes back: it is new again.
	current = nil
	run(t)
	current = []*NetworkData{est}
	if got := run(t); len(got) != 1 {
		t.Fatalf("reappeared: want 1 event, got %d", len(got))
	}
}

func TestNetworkCollector_AttachesOwningProcess(t *testing.T) {
	c := NewNetworkCollector()
	lookup := staticLookup{77: {"cmd.exe", `C:\Windows\System32\cmd.exe`}}
	c.SetProcessLookup(lookup)

	conn := &NetworkData{PID: 77}
	c.attachProcess(conn, lookup)
	if conn.ProcessName != "cmd.exe" || conn.ProcessPath != `C:\Windows\System32\cmd.exe` {
		t.Fatalf("process not attached: %+v", conn)
	}

	conn = &NetworkData{PID: 78}
	c.attachProcess(conn, lookup)
	if conn.ProcessName != "unknown" || conn.ProcessPath != "" {
		t.Fatalf("unknown owner must stay unknown: %+v", conn)
	}
}

type staticLookup map[int][2]string

func (s staticLookup) LookupProcess(pid int) (string, string, bool) {
	v, ok := s[pid]
	return v[0], v[1], ok
}

func TestIsReportable(t *testing.T) {
	tests := []struct {
		name string
		conn NetworkData
		want bool
	}{
		{"outbound", NetworkData{RemoteAddress: "8.8.8.8", RemotePort: 443, State: "ESTABLISHED"}, true},
		{"private peer", NetworkData{RemoteAddress: "10.1.2.3", RemotePort: 445, State: "ESTABLISHED"}, true},
		{"ipv6 peer", NetworkData{RemoteAddress: "2606:4700::1111", RemotePort: 443, State: "ESTABLISHED"}, true},
		{"loopback", NetworkData{RemoteAddress: "127.0.0.1", RemotePort: 8080, State: "ESTABLISHED"}, false},
		{"ipv6 loopback", NetworkData{RemoteAddress: "::1", RemotePort: 8080, State: "ESTABLISHED"}, false},
		{"listener", NetworkData{RemoteAddress: "0.0.0.0", RemotePort: 0, State: "LISTEN"}, false},
		{"time wait", NetworkData{RemoteAddress: "8.8.8.8", RemotePort: 443, State: "TIME_WAIT"}, false},
		{"no port", NetworkData{RemoteAddress: "8.8.8.8", RemotePort: 0, State: "ESTABLISHED"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := tt.conn
			if got := isReportable(&conn); got != tt.want {
				t.Fatalf("isReportable = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCanonicalState(t *testing.T) {
	for in, want := range map[string]string{
		"ESTAB": "ESTABLISHED", "TIME-WAIT": "TIME_WAIT", "syn-sent": "SYN_SENT",
		"ESTABLISHED": "ESTABLISHED", "LISTEN": "LISTEN", "syn-recv": "SYN_RCVD",
	} {
		if got := canonicalState(in); got != want {
			t.Errorf("canonicalState(%q) = %q, want %q", in, got, want)
		}
	}
}

// Starting a collector with a nil channel must neither collect anything nor
// block: collecting data just to discard it would waste CPU for no value.
func TestCollectors_NilChannelIsANoOp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	called := false
	pc := NewProcessCollector()
	pc.snap = func() ([]ProcessEntry, error) { called = true; return nil, nil }
	nc := NewNetworkCollector()
	nc.list = func() ([]*NetworkData, error) { called = true; return nil, nil }

	done := make(chan struct{})
	go func() {
		pc.Start(ctx, nil)
		nc.Start(ctx, nil)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Start(ctx, nil) did not return")
	}
	if called {
		t.Fatal("collector took a snapshot although nobody consumes its events")
	}
}
