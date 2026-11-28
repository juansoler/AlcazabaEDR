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

	"sentinel/pkg/agent/collectors"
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
var protectedWindowsProcesses = map[string]bool{
	"system": true, "registry": true, "smss.exe": true, "csrss.exe": true,
	"wininit.exe": true, "winlogon.exe": true, "services.exe": true,
	"lsass.exe": true, "svchost.exe": true, "dwm.exe": true, "fontdrvhost.exe": true,
}

func terminateProcess(target string) actionResult {
	pid64, err := strconv.ParseInt(target, 10, 32)
	if err != nil || pid64 <= 4 {
		return actionFail("%q is not a valid PID of a user process", target)
	}
	pid := uint32(pid64)
	if pid == uint32(os.Getpid()) {
		return actionFail("refusing to terminate the Sentinel agent itself (PID %d)", pid)
	}

	image := collectors.ImagePath(pid)
	if name := strings.ToLower(filepath.Base(image)); protectedWindowsProcesses[name] {
		return actionFail("refusing to terminate the protected system process %s (PID %d)", filepath.Base(image), pid)
	}

	handle, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return actionFail("cannot open process %d: %v", pid, err)
	}
	defer windows.CloseHandle(handle)

	if err := windows.TerminateProcess(handle, 1); err != nil {
		return actionFail("cannot terminate process %d: %v", pid, err)
	}
	return actionOK("process %d (%s) terminated", pid, filepath.Base(image))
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
