//go:build windows

package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/systray"
	"golang.org/x/sys/windows"
)

var (
	trayMu    sync.Mutex
	agentTray *AgentTrayUI
	// lastTrayCountUpdate throttles the "events sent" tray counter.
	lastTrayCountUpdate atomic.Int64
)

type AgentTrayUI struct {
	ConnectedItem *systray.MenuItem
	StatusItem    *systray.MenuItem
	AgentIDItem   *systray.MenuItem
	EventsItem    *systray.MenuItem
	VersionItem   *systray.MenuItem
}

func main() {
	fmt.Printf("Sentinel EDR Agent %s (Windows)\n", version)

	go systray.Run(onSystrayReady, onSystrayExit)
	// Give the tray a moment to initialize before status updates arrive.
	time.Sleep(500 * time.Millisecond)

	runAgent(agentHooks{
		onConnected: updateTrayConnected,
		onStatus:    updateTrayStatus,
		onAgentID:   updateTrayAgentID,
		onEventSent: updateTrayEventCount,
	})
	systray.Quit()
}

func onSystrayReady() {
	systray.SetTitle("Sentinel EDR")
	systray.SetTooltip("Sentinel EDR Agent - Initializing")

	// The icon is optional: it is looked up next to the executable.
	for _, ext := range []string{".ico", ".png", ".jpg"} {
		if exe, err := os.Executable(); err == nil {
			if data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "cybersec"+ext)); err == nil {
				systray.SetIcon(data)
				break
			}
		}
	}

	tray := &AgentTrayUI{
		ConnectedItem: systray.AddMenuItem("Disconnected", "Connection status"),
		StatusItem:    systray.AddMenuItem("Status: Starting...", "Agent status"),
		AgentIDItem:   systray.AddMenuItem("Agent ID: ...", "Agent identifier"),
		EventsItem:    systray.AddMenuItem("Events sent: 0", "Event counter"),
		VersionItem:   systray.AddMenuItem("Version: "+version, "Agent version"),
	}
	tray.ConnectedItem.Disable()
	tray.StatusItem.Disable()
	tray.AgentIDItem.Disable()
	tray.EventsItem.Disable()
	tray.VersionItem.Disable()

	systray.AddSeparator()
	quitItem := systray.AddMenuItem("Quit", "Exit agent")

	trayMu.Lock()
	agentTray = tray
	trayMu.Unlock()

	go func() {
		<-quitItem.ClickedCh
		systray.Quit()
		os.Exit(0)
	}()
	log.Println("Systray initialized")
}

func onSystrayExit() {
	log.Println("Systray exiting")
}

// withTray runs f with the current tray, if it has been initialized.
func withTray(f func(tray *AgentTrayUI)) {
	trayMu.Lock()
	tray := agentTray
	trayMu.Unlock()
	if tray != nil {
		f(tray)
	}
}

func updateTrayConnected(connected bool) {
	withTray(func(tray *AgentTrayUI) {
		if connected {
			tray.ConnectedItem.SetTitle("Connected")
			systray.SetTooltip("Sentinel EDR Agent - Connected")
		} else {
			tray.ConnectedItem.SetTitle("Disconnected")
			systray.SetTooltip("Sentinel EDR Agent - Disconnected")
		}
	})
}

func updateTrayStatus(status string) {
	withTray(func(tray *AgentTrayUI) {
		tray.StatusItem.SetTitle("Status: " + status)
	})
}

func updateTrayAgentID(id string) {
	withTray(func(tray *AgentTrayUI) {
		tray.AgentIDItem.SetTitle("Agent ID: " + id)
	})
}

// updateTrayEventCount refreshes the counter at most once per second: the
// startup snapshot alone can produce hundreds of events in a burst.
func updateTrayEventCount() {
	now := time.Now().Unix()
	if last := lastTrayCountUpdate.Load(); now == last {
		return
	}
	lastTrayCountUpdate.Store(now)
	withTray(func(tray *AgentTrayUI) {
		tray.EventsItem.SetTitle("Events sent: " + formatNumber(eventCount.Load()))
	})
}

func formatNumber(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fK", float64(n)/1_000)
	default:
		return strconv.FormatInt(n, 10)
	}
}

// --- platform specifics (Windows) --------------------------------------------

// defaultStateDirectory is the agent's state directory.
func defaultStateDirectory() string {
	if dir := os.Getenv("ProgramData"); dir != "" {
		return filepath.Join(dir, "Sentinel")
	}
	return filepath.Join(os.TempDir(), "Sentinel")
}

// protectedWindowsProcesses are never terminated on request: killing them
// crashes or cripples the operating system.
var protectedProcessNames = map[string]bool{
	"system": true, "registry": true, "smss.exe": true, "csrss.exe": true,
	"wininit.exe": true, "winlogon.exe": true, "services.exe": true,
	"lsass.exe": true, "svchost.exe": true, "dwm.exe": true, "fontdrvhost.exe": true,
	"lsaiso.exe": true, "memcompression": true, "secure system": true,
}

var procNtSuspendProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtSuspendProcess")

// platformSuspendPID freezes every thread of a process so it cannot act
// (or respawn children) while its tree is being terminated.
func platformSuspendPID(pid uint32) error {
	handle, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	if status, _, _ := procNtSuspendProcess.Call(uintptr(handle)); status != 0 {
		return fmt.Errorf("NtSuspendProcess: NTSTATUS 0x%x", status)
	}
	return nil
}

func platformKillPID(pid uint32) error {
	handle, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return fmt.Errorf("cannot open process: %w", err)
	}
	defer windows.CloseHandle(handle)
	return windows.TerminateProcess(handle, 1)
}

// protectedQuarantinePath refuses the files whose removal would break the
// agent itself.
func protectedQuarantinePath(filePath string) string {
	if exe, err := os.Executable(); err == nil && isWithin(filePath, filepath.Dir(exe)) {
		return "it is inside the Sentinel agent installation"
	}
	return ""
}

// neutralizeQuarantined is a no-op on Windows: the ".quarantine" extension
// added by the move already prevents direct execution. Restricting the ACL
// of the quarantine directory is left to the installer.
func neutralizeQuarantined(string) {}

// blockNetworkTarget blocks an IP with Windows Firewall in both directions.
// Outbound is the one that matters for a compromised host talking to its C2.
func blockNetworkTarget(target string) actionResult {
	ip := net.ParseIP(target)
	if ip == nil {
		return actionFail("network blocking needs an IP address; %q is not one (domains are not supported)", target)
	}

	for _, dir := range []string{"out", "in"} {
		// Arguments are passed directly to netsh (no shell), and the address
		// has been validated, so nothing here is open to injection.
		cmd := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			fmt.Sprintf("name=Sentinel Block %s (%s)", ip, dir),
			"dir="+dir, "action=block", "remoteip="+ip.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			return actionFail("cannot block %s (%s): %v: %s", ip, dir, err, strings.TrimSpace(string(out)))
		}
	}
	return actionOK("IP %s blocked (inbound and outbound)", ip)
}

// isolateHost blocks all outbound/inbound traffic except the Sentinel server IP
// and essential DHCP/DNS so the endpoint remains manageable.
func isolateHost(serverAddr string) actionResult {
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		host = serverAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		if addrs, err := net.LookupIP(host); err == nil && len(addrs) > 0 {
			ip = addrs[0]
		}
	}
	if ip == nil {
		return actionFail("isolate needs a valid server IP or resolvable host, got %q", serverAddr)
	}

	cmds := [][]string{
		{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Allow Server", "dir=out", "action=allow", "remoteip=" + ip.String()},
		{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Allow DNS", "dir=out", "action=allow", "protocol=UDP", "remoteport=53"},
		{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Block All Out", "dir=out", "action=block", "remoteip=any"},
		{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Block All In", "dir=in", "action=block", "remoteip=any"},
	}
	for _, args := range cmds {
		if out, err := exec.Command("netsh", args...).CombinedOutput(); err != nil {
			return actionFail("isolate failed (%v): %s", err, strings.TrimSpace(string(out)))
		}
	}
	return actionOK("host isolated (only Sentinel server %s and DNS allowed)", ip)
}

func unisolateHost() actionResult {
	names := []string{
		"Sentinel Isolate Allow Server",
		"Sentinel Isolate Allow DNS",
		"Sentinel Isolate Block All Out",
		"Sentinel Isolate Block All In",
	}
	for _, name := range names {
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name).Run()
	}
	return actionOK("host isolation removed")
}
