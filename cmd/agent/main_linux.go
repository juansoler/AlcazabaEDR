//go:build linux

package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func hasDesktopSession() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_HEADLESS")), "true") {
		return false
	}
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DBUS_SESSION_BUS_ADDRESS") != ""
}

func openLocalURL(u string) {
	_ = exec.Command("xdg-open", u).Start()
}

func main() {
	if hasTrayFlag(os.Args[1:]) {
		if !hasDesktopSession() {
			log.Println("tray mode requires an interactive desktop session")
			return
		}
		runTrayClient()
		return
	}
	if hasDesktopSession() {
		log.Printf("Sentinel EDR Agent v%s (Linux, desktop)", version)
		startAgentTray()
		runAgent(desktopTrayHooks())
		stopAgentTray()
		return
	}
	log.Printf("Sentinel EDR Agent v%s (Linux, headless)", version)
	runAgent(agentHooks{})
}

// defaultStateDirectory is the agent's state directory.
func defaultStateDirectory() string {
	return "/var/lib/sentinel"
}

// protectedLinuxProcesses are never terminated on request: the system cannot
// run (or be reached) without them.
var protectedProcessNames = map[string]bool{
	"systemd": true, "init": true, "sshd": true,
	"dbus-daemon": true, "systemd-journald": true, "systemd-logind": true,
	"systemd-udevd": true, "networkmanager": true, "containerd": true,
	"dockerd": true, "sentinel-agent": true,
}

func platformSuspendPID(pid uint32) error {
	return syscall.Kill(int(pid), syscall.SIGSTOP)
}

func platformResumePID(pid uint32) error {
	return syscall.Kill(int(pid), syscall.SIGCONT)
}

func platformKillPID(pid uint32) error {
	return syscall.Kill(int(pid), syscall.SIGKILL)
}

func isolateHost(serverAddr string) actionResult {
	ip := resolveHostIP(serverAddr)
	if ip == nil {
		return actionFail("isolate needs a valid server IP or resolvable host, got %q", serverAddr)
	}
	family := "ip"
	if ip.To4() == nil {
		family = "ip6"
	}
	_ = unisolateHost()
	script := fmt.Sprintf(`table inet sentinel_isolate {
	chain input {
		type filter hook input priority 0; policy drop;
		iif "lo" accept
		ct state established,related accept
		%s saddr %s accept
		udp sport 67 udp dport 68 accept
	}
	chain output {
		type filter hook output priority 0; policy drop;
		oif "lo" accept
		ct state established,related accept
		%s daddr %s accept
		udp dport 53 accept
		tcp dport 53 accept
		udp sport 68 udp dport 67 accept
	}
}
`, family, ip.String(), family, ip.String())
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return actionFail("isolate failed (%v): %s", err, strings.TrimSpace(string(out)))
	}
	return actionOK("host isolated (only Sentinel server %s, DNS, and DHCP allowed)", ip)
}

func unisolateHost() actionResult {
	if out, err := exec.Command("nft", "delete", "table", "inet", "sentinel_isolate").CombinedOutput(); err != nil {
		if !strings.Contains(strings.ToLower(string(out)), "no such file") {
			return actionFail("unisolate failed (%v): %s", err, strings.TrimSpace(string(out)))
		}
	}
	return actionOK("host isolation removed")
}

// protectedQuarantinePath refuses the files the system needs to boot or to
// manage itself (and the agent's own files): moving them by mistake would
// take the host down.
func protectedQuarantinePath(filePath string) string {
	agentDir, _ := filepath.EvalSymlinks(defaultStateDirectory())
	for _, prefix := range []string{
		"/boot", "/proc", "/sys", "/dev", "/lib", "/lib64", "/bin", "/sbin",
		"/usr/lib", "/usr/bin", "/usr/sbin", "/usr/local/lib", agentDir,
	} {
		if prefix != "" && isWithin(filePath, prefix) {
			return "it is inside the system path " + prefix
		}
	}
	return ""
}

// neutralizeQuarantined makes a quarantined file unusable until it is
// restored: it cannot be executed or read by anyone.
func neutralizeQuarantined(path string) {
	if err := os.Chmod(path, 0); err != nil {
		log.Printf("warning: cannot restrict the permissions of the quarantined file %s: %v", path, err)
	}
}

func ensureLinuxBlockTable() error {
	script := `add table inet sentinel_block
table inet sentinel_block {
	set blocked_v4 {
		type ipv4_addr
	}
	set blocked_v6 {
		type ipv6_addr
	}
	chain output {
		type filter hook output priority 0; policy accept;
		ip daddr @blocked_v4 drop
		ip6 daddr @blocked_v6 drop
	}
	chain input {
		type filter hook input priority 0; policy accept;
		ip saddr @blocked_v4 drop
		ip6 saddr @blocked_v6 drop
	}
}
`
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft init failed (%v): %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// blockNetworkTarget blocks an IP on Linux using nftables sets (with iptables fallback).
func blockNetworkTarget(target string) actionResult {
	ip, rejectReason := validateBlockableIP(target, serverAddress())
	if ip == nil {
		return actionFail("%s", rejectReason)
	}
	family := "ip"
	setName := "blocked_v4"
	if ip.To4() == nil {
		family = "ip6"
		setName = "blocked_v6"
	}
	if _, err := exec.LookPath("nft"); err == nil {
		if err := ensureLinuxBlockTable(); err != nil {
			return actionFail("%v", err)
		}
		if out, err := exec.Command("nft", "add", "element", "inet", "sentinel_block", setName, "{", ip.String(), "}").CombinedOutput(); err != nil {
			return actionFail("nft block %s failed (%v): %s", ip, err, strings.TrimSpace(string(out)))
		}
		return actionOK("IP %s blocked via nftables (inbound and outbound)", ip)
	}
	ipt := "iptables"
	if family == "ip6" {
		ipt = "ip6tables"
	}
	if out, err := exec.Command(ipt, "-A", "OUTPUT", "-d", ip.String(), "-j", "DROP").CombinedOutput(); err != nil {
		return actionFail("%s block out failed (%v): %s", ipt, err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command(ipt, "-A", "INPUT", "-s", ip.String(), "-j", "DROP").CombinedOutput(); err != nil {
		return actionFail("%s block in failed (%v): %s", ipt, err, strings.TrimSpace(string(out)))
	}
	return actionOK("IP %s blocked via %s (inbound and outbound)", ip, ipt)
}

func unblockNetworkTarget(target string) actionResult {
	ip := net.ParseIP(strings.TrimSpace(target))
	if ip == nil {
		return actionFail("network unblocking needs an IP address; %q is not one", target)
	}
	setName := "blocked_v4"
	ipt := "iptables"
	if ip.To4() == nil {
		setName = "blocked_v6"
		ipt = "ip6tables"
	}
	if _, err := exec.LookPath("nft"); err == nil {
		_ = exec.Command("nft", "delete", "element", "inet", "sentinel_block", setName, "{", ip.String(), "}").Run()
	}
	_ = exec.Command(ipt, "-D", "OUTPUT", "-d", ip.String(), "-j", "DROP").Run()
	_ = exec.Command(ipt, "-D", "INPUT", "-s", ip.String(), "-j", "DROP").Run()
	return actionOK("IP %s unblocked", ip)
}

func platformNotifyThreat(title, description, severity, processName, pid string) {
	log.Printf("THREAT ALERT [%s]: %s (%s PID=%s) - %s", severity, title, processName, pid, description)
	if hasDesktopSession() {
		if _, err := exec.LookPath("notify-send"); err == nil {
			summary := fmt.Sprintf("Sentinel EDR — Alerta %s", strings.ToUpper(severity))
			body := title
			if description != "" {
				body += "\n" + description
			}
			_ = exec.Command("notify-send", "-u", "critical", summary, body).Start()
		}
	}
}
