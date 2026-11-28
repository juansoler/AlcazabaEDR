//go:build windows

package collectors

import (
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// startMarkerProcess starts a child whose command line carries marker and
// returns its PID. The child is killed when the test ends.
func startMarkerProcess(t *testing.T, exe, marker string) uint32 {
	t.Helper()

	cmd := exec.Command(exe, "-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 60 # "+marker)
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start %s: %v", exe, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	time.Sleep(300 * time.Millisecond)
	return uint32(cmd.Process.Pid)
}

func openForRead(t *testing.T, pid uint32) windows.Handle {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		t.Fatalf("OpenProcess(%d): %v", pid, err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	return h
}

func TestReadCommandLine_Native64Bit(t *testing.T) {
	exe, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not available")
	}
	marker := "sentinel-probe-" + strconv.Itoa(os.Getpid())
	pid := startMarkerProcess(t, exe, marker)

	h := openForRead(t, pid)
	wow64 := false
	if err := windows.IsWow64Process(h, &wow64); err != nil || wow64 {
		t.Skipf("powershell.exe is not a native 64-bit process here (err=%v, wow64=%v)", err, wow64)
	}

	got := readCommandLine(h)
	if !strings.Contains(got, marker) {
		t.Fatalf("command line of a 64-bit process not read: %q", got)
	}
}

func TestReadCommandLine_WOW64(t *testing.T) {
	exe := filepath.Join(os.Getenv("SystemRoot"), "SysWOW64", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(exe); err != nil {
		t.Skip("32-bit PowerShell not available")
	}
	marker := "sentinel-probe-wow64-" + strconv.Itoa(os.Getpid())
	pid := startMarkerProcess(t, exe, marker)

	h := openForRead(t, pid)
	wow64 := false
	if err := windows.IsWow64Process(h, &wow64); err != nil || !wow64 {
		t.Skip("child is not a WOW64 process on this system")
	}

	got := readCommandLine(h)
	if !strings.Contains(got, marker) {
		t.Fatalf("command line of a 32-bit (WOW64) process not read: %q", got)
	}
}

// The snapshot must describe the running system as it is: the test's own
// process has to appear with its real path, command line and creation time.
func TestProcessCollector_SnapshotIsReal(t *testing.T) {
	procs, err := NewProcessCollector().getProcessesNative()
	if err != nil {
		t.Fatalf("getProcessesNative: %v", err)
	}

	selfPath, _ := os.Executable()
	var self *ProcessEntry
	for i := range procs {
		p := &procs[i]
		if p.Name == "" {
			t.Fatalf("entry without a name: %+v", *p)
		}
		// PID 0 is the idle process; it has no path and is never reported.
		if p.ProcessID == 0 {
			continue
		}
		if int(p.ProcessID) == os.Getpid() {
			self = p
		}
	}
	if self == nil {
		t.Fatal("the test process itself is missing from the snapshot")
	}
	if !strings.EqualFold(self.ExePath, selfPath) {
		t.Errorf("image path = %q, want %q", self.ExePath, selfPath)
	}
	if !strings.Contains(self.CommandLine, "-test") {
		t.Errorf("command line = %q, want it to contain the test flags", self.CommandLine)
	}
	if self.CreateTime < time.Now().Add(-time.Hour).Unix() {
		t.Errorf("creation time = %d, want a recent Unix time", self.CreateTime)
	}
}

func TestProcessCollector_DescribeOwnProcess(t *testing.T) {
	c := NewProcessCollector()
	procs, err := c.getProcessesNative()
	if err != nil {
		t.Fatalf("getProcessesNative: %v", err)
	}

	byPID := make(map[uint32]ProcessEntry, len(procs))
	for _, p := range procs {
		byPID[p.ProcessID] = p
	}
	self, ok := byPID[uint32(os.Getpid())]
	if !ok {
		t.Fatal("the test process itself is missing from the snapshot")
	}

	data := c.describePlatform(self, byPID, false)
	if data.Username == "" || data.Username == unknownUser {
		t.Errorf("owner of the test process not resolved: %q", data.Username)
	}
	if data.SessionID <= 0 {
		t.Errorf("session ID = %d, want a positive value", data.SessionID)
	}
	if len(data.Hash) != 64 {
		t.Errorf("SHA-256 of the image not computed: %q", data.Hash)
	}
	if data.Path == "" || data.ID != os.Getpid() {
		t.Errorf("unexpected event: %+v", data)
	}
}

func TestParseTCPTable_DecodesRows(t *testing.T) {
	v4 := make([]byte, 4+tcpRowSizeV4)
	binary.LittleEndian.PutUint32(v4[0:4], 1)
	row := v4[4:]
	// Addresses are stored as memory-resident bytes (1.2.3.4) and ports as
	// 16-bit network-order values (443 = 0x01BB, 4444 = 0x115C).
	binary.LittleEndian.PutUint32(row[0:4], 5) // ESTABLISHED
	binary.LittleEndian.PutUint32(row[4:8], 0x04030201)
	binary.LittleEndian.PutUint32(row[8:12], 0xBB01)
	binary.LittleEndian.PutUint32(row[12:16], 0x08070605)
	binary.LittleEndian.PutUint32(row[16:20], 0x5C11)
	binary.LittleEndian.PutUint32(row[20:24], 31337)

	rows := parseTCPTable(v4, false)
	if len(rows) != 1 {
		t.Fatalf("decoded %d rows, want 1", len(rows))
	}
	want := NetworkData{Protocol: "tcp", LocalAddress: "1.2.3.4", LocalPort: 443, RemoteAddress: "5.6.7.8",
		RemotePort: 4444, State: "ESTABLISHED", PID: 31337}
	if *rows[0] != want {
		t.Errorf("row = %+v, want %+v", *rows[0], want)
	}
}

func TestExtendedTCPTable_DecodesOwnConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	table, err := extendedTCPTable(windows.AF_INET)
	if err != nil {
		t.Fatalf("extendedTCPTable: %v", err)
	}
	rows := parseTCPTable(table, false)

	self := uint32(os.Getpid())
	listenPort := uint32(listener.Addr().(*net.TCPAddr).Port)
	clientPort := uint32(client.LocalAddr().(*net.TCPAddr).Port)
	serverPort := uint32(server.LocalAddr().(*net.TCPAddr).Port)

	var sawListener, sawClient, sawServer bool
	for _, r := range rows {
		if r.PID != int(self) {
			continue
		}
		switch {
		case r.State == "LISTEN" && r.LocalPort == int(listenPort):
			sawListener = true
		case r.State == "ESTABLISHED" && r.LocalPort == int(clientPort) && r.RemotePort == int(listenPort):
			sawClient = true
		case r.State == "ESTABLISHED" && r.LocalPort == int(serverPort) && r.RemotePort == int(clientPort):
			sawServer = true
		}
	}
	if !sawListener || !sawClient || !sawServer {
		t.Fatalf("own sockets not decoded (listener=%v client=%v accepted=%v) out of %d rows", sawListener, sawClient, sawServer, len(rows))
	}

	if _, err := NewNetworkCollector().listConnections(); err != nil {
		t.Fatalf("listConnections: %v", err)
	}
}
