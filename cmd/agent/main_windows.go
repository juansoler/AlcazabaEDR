//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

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
	OpenPanelItem  *systray.MenuItem
	ConnectedItem  *systray.MenuItem
	StatusItem     *systray.MenuItem
	SignaturesItem *systray.MenuItem
	DetectionsItem *systray.MenuItem
	AgentIDItem    *systray.MenuItem
	EventsItem     *systray.MenuItem
	VersionItem    *systray.MenuItem
	SyncRulesItem  *systray.MenuItem
	CheckUpdItem   *systray.MenuItem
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
		onRefresh:   refreshTraySummary,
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
		OpenPanelItem:  systray.AddMenuItem("Abrir Panel Sentinel EDR", "Abrir consola local de estado, firmas y cuarentena"),
		ConnectedItem:  systray.AddMenuItem("Desconectado", "Estado de conexión"),
		StatusItem:     systray.AddMenuItem("Estado: Iniciando...", "Estado del agente"),
		SignaturesItem: systray.AddMenuItem("Firmas YARA: 0 reglas", "Estado del fichero de firmas"),
		DetectionsItem: systray.AddMenuItem("Detecciones: 0 | Cuarentena: 0", "Resumen local"),
		AgentIDItem:    systray.AddMenuItem("Agent ID: ...", "Identificador del agente"),
		EventsItem:     systray.AddMenuItem("Eventos enviados: 0", "Contador de eventos"),
		VersionItem:    systray.AddMenuItem("Versión: "+version, "Versión del agente"),
	}
	tray.ConnectedItem.Disable()
	tray.StatusItem.Disable()
	tray.SignaturesItem.Disable()
	tray.DetectionsItem.Disable()
	tray.AgentIDItem.Disable()
	tray.EventsItem.Disable()
	tray.VersionItem.Disable()

	systray.AddSeparator()
	tray.SyncRulesItem = systray.AddMenuItem("Sincronizar Firmas YARA", "Descargar últimas firmas del servidor")
	tray.CheckUpdItem = systray.AddMenuItem("Buscar Actualización", "Comprobar nueva versión del agente")
	systray.AddSeparator()
	quitItem := systray.AddMenuItem("Salir", "Cerrar agente")

	trayMu.Lock()
	agentTray = tray
	trayMu.Unlock()

	go func() {
		for {
			select {
			case <-tray.OpenPanelItem.ClickedCh:
				uiURL := globalState.Snapshot().LocalUIURL
				if uiURL == "" {
					uiURL = "http://" + defaultLocalUIAddr
				}
				_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", uiURL).Start()
			case <-tray.SyncRulesItem.ClickedCh:
				go func() {
					_, _, _ = syncSignaturesNow(context.Background(), resolvedHTTPURL(), os.Getenv("SENTINEL_API_KEY"))
					refreshTraySummary()
				}()
			case <-tray.CheckUpdItem.ClickedCh:
				go func() {
					_, _, _ = checkAndApplyUpdate(context.Background(), &http.Client{Timeout: 60 * time.Second}, resolvedHTTPURL(), os.Getenv("SENTINEL_API_KEY"), version, false, true)
					refreshTraySummary()
				}()
			case <-quitItem.ClickedCh:
				systray.Quit()
				os.Exit(0)
			}
		}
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
			tray.ConnectedItem.SetTitle("Conectado (gRPC)")
			systray.SetTooltip("Sentinel EDR Agent - Protegido y Conectado")
		} else {
			tray.ConnectedItem.SetTitle("Desconectado")
			systray.SetTooltip("Sentinel EDR Agent - Desconectado")
		}
	})
	refreshTraySummary()
}

func refreshTraySummary() {
	snap := globalState.Snapshot()
	withTray(func(tray *AgentTrayUI) {
		tray.SignaturesItem.SetTitle(fmt.Sprintf("Firmas YARA: %d reglas", snap.YARARuleCount))
		tray.DetectionsItem.SetTitle(fmt.Sprintf("Detecciones: %d | Cuarentena: %d", snap.DetectionsCount, snap.QuarantineCount))
		if snap.UpdateAvailable && snap.LatestVersion != "" {
			tray.VersionItem.SetTitle(fmt.Sprintf("Versión: %s (Nueva: %s)", version, snap.LatestVersion))
		} else {
			tray.VersionItem.SetTitle("Versión: " + version)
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
	"explorer.exe": true, "msmpeng.exe": true, "sihost.exe": true,
	"taskhostw.exe": true, "sentinel-agent.exe": true,
}

var (
	procNtSuspendProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtSuspendProcess")
	procNtResumeProcess  = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")
)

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

// platformResumePID resumes every thread of a previously suspended process.
func platformResumePID(pid uint32) error {
	handle, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	if status, _, _ := procNtResumeProcess.Call(uintptr(handle)); status != 0 {
		return fmt.Errorf("NtResumeProcess: NTSTATUS 0x%x", status)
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

// protectedQuarantinePath refuses files whose removal or overwrite would break
// the operating system or the Sentinel agent itself.
func protectedQuarantinePath(filePath string) string {
	if exe, err := os.Executable(); err == nil && isWithin(filePath, filepath.Dir(exe)) {
		return "it is inside the Sentinel agent installation"
	}
	winRoot := os.Getenv("SystemRoot")
	if winRoot == "" {
		winRoot = `C:\Windows`
	}
	progFiles := os.Getenv("ProgramFiles")
	if progFiles == "" {
		progFiles = `C:\Program Files`
	}
	progFilesX86 := os.Getenv("ProgramFiles(x86)")
	if progFilesX86 == "" {
		progFilesX86 = `C:\Program Files (x86)`
	}
	for _, dir := range []string{winRoot, progFiles, progFilesX86, defaultStateDirectory()} {
		if dir != "" && isWithin(filePath, dir) {
			return "it is inside the protected system path " + dir
		}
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
	ip, rejectReason := validateBlockableIP(target, serverAddress())
	if ip == nil {
		return actionFail("%s", rejectReason)
	}

	for _, dir := range []string{"out", "in"} {
		cmd := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			fmt.Sprintf("name=Sentinel Block %s (%s)", ip, dir),
			"dir="+dir, "action=block", "remoteip="+ip.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			return actionFail("cannot block %s (%s): %v: %s", ip, dir, err, strings.TrimSpace(string(out)))
		}
	}
	return actionOK("IP %s blocked (inbound and outbound)", ip)
}

func unblockNetworkTarget(target string) actionResult {
	ip := net.ParseIP(strings.TrimSpace(target))
	if ip == nil {
		return actionFail("network unblocking needs an IP address; %q is not one", target)
	}
	for _, dir := range []string{"out", "in"} {
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule",
			fmt.Sprintf("name=Sentinel Block %s (%s)", ip, dir)).Run()
	}
	return actionOK("IP %s unblocked (inbound and outbound)", ip)
}

// isolateHost blocks all outbound/inbound traffic except the Sentinel server IP
// so the endpoint remains manageable. Because Windows Filtering Platform
// evaluates block rules ahead of allow rules, the block rules target the exact
// complement IP ranges excluding the Sentinel server IP.
func isolateHost(serverAddr string) actionResult {
	ip := resolveHostIP(serverAddr)
	if ip == nil {
		return actionFail("isolate needs a valid server IP or resolvable host, got %q", serverAddr)
	}

	_ = unisolateHost()

	var cmds [][]string
	cmds = append(cmds,
		[]string{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Allow Server Out", "dir=out", "action=allow", "remoteip=" + ip.String()},
		[]string{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Allow Server In", "dir=in", "action=allow", "remoteip=" + ip.String()},
	)
	if v4 := ip.To4(); v4 != nil {
		blockSpec := strings.Join(complementIPv4BlockRanges(v4), ",")
		cmds = append(cmds,
			[]string{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Block All Out", "dir=out", "action=block", "remoteip=" + blockSpec},
			[]string{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Block All In", "dir=in", "action=block", "remoteip=" + blockSpec},
			[]string{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Block IPv6 Out", "dir=out", "action=block", "remoteip=0000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
			[]string{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Block IPv6 In", "dir=in", "action=block", "remoteip=0000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		)
	} else {
		// IPv6 management server: block all IPv4; allow IPv6 server traffic.
		cmds = append(cmds,
			[]string{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Block All Out", "dir=out", "action=block", "remoteip=0.0.0.0-255.255.255.255"},
			[]string{"advfirewall", "firewall", "add", "rule", "name=Sentinel Isolate Block All In", "dir=in", "action=block", "remoteip=0.0.0.0-255.255.255.255"},
		)
	}
	for _, args := range cmds {
		if out, err := exec.Command("netsh", args...).CombinedOutput(); err != nil {
			_ = unisolateHost()
			return actionFail("isolate failed (%v): %s", err, strings.TrimSpace(string(out)))
		}
	}
	return actionOK("host isolated (Sentinel management channel %s preserved)", ip)
}

func unisolateHost() actionResult {
	names := []string{
		"Sentinel Isolate Allow Server",
		"Sentinel Isolate Allow Server Out",
		"Sentinel Isolate Allow Server In",
		"Sentinel Isolate Allow DNS",
		"Sentinel Isolate Block All Out",
		"Sentinel Isolate Block All In",
		"Sentinel Isolate Block IPv6 Out",
		"Sentinel Isolate Block IPv6 In",
	}
	for _, name := range names {
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name).Run()
	}
	return actionOK("host isolation removed")
}

var (
	procMessageBoxW                = windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW")
	procWTSGetActiveConsoleSession = windows.NewLazySystemDLL("kernel32.dll").NewProc("WTSGetActiveConsoleSessionId")
	procWTSSendMessageW            = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSSendMessageW")
)

// platformNotifyThreat shows an interactive alert dialog on the active user
// desktop session (works both when running interactively and as SYSTEM/Task Scheduler).
func platformNotifyThreat(title, description, severity, processName, pid string) {
	if title == "" {
		title = "Amenaza detectada"
	}
	header := fmt.Sprintf("Sentinel EDR - Alerta %s", strings.ToUpper(severity))
	body := fmt.Sprintf("%s\n\n%s", title, description)
	if processName != "" || pid != "" {
		body += fmt.Sprintf("\n\nProceso: %s (PID: %s)", processName, pid)
	}

	const (
		mbOK          = 0x00000000
		mbYesNo       = 0x00000004
		mbIconWarning = 0x00000030
		mbSystemModal = 0x00001000
		mbSetFg       = 0x00010000
		mbTopMost     = 0x00040000
		idYes         = 6
	)

	flags := uintptr(mbIconWarning | mbSystemModal | mbSetFg | mbTopMost)
	if pid != "" {
		body += "\n\n¿Deseas TERMINAR este proceso ahora mismo?"
		flags |= mbYesNo
	} else {
		flags |= mbOK
	}

	titlePtr, _ := windows.UTF16PtrFromString(header)
	bodyPtr, _ := windows.UTF16PtrFromString(body)

	observedAt := time.Now().Unix()
	var response uint32
	sessionID, _, _ := procWTSGetActiveConsoleSession.Call()
	ok, _, _ := procWTSSendMessageW.Call(
		0, // WTS_CURRENT_SERVER_HANDLE
		sessionID,
		uintptr(unsafe.Pointer(titlePtr)),
		uintptr(len(header)*2),
		uintptr(unsafe.Pointer(bodyPtr)),
		uintptr(len(body)*2),
		flags,
		60, // bound modal wait to 60s so stale prompts never kill recycled PIDs hours later
		uintptr(unsafe.Pointer(&response)),
		1, // bWait = TRUE
	)
	if ok == 0 {
		ret, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(bodyPtr)), uintptr(unsafe.Pointer(titlePtr)), flags)
		response = uint32(ret)
	}

	if pid != "" && response == idYes {
		res := terminateTree(ActionParameters{
			TargetID:   pid,
			TargetType: "process",
			NotAfter:   observedAt + 10,
		})
		log.Printf("user-triggered termination for PID %s: success=%v msg=%s", pid, res.Success, res.Message)
	}
}
