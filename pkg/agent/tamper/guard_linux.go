//go:build linux

package tamper

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const linuxAntiTamperDropIn = `[Unit]
RefuseManualStop=yes
StartLimitIntervalSec=0

[Service]
Restart=always
RestartSec=2
TimeoutStopSec=5
OOMScoreAdjust=-900
`

const linuxWatchdogService = `[Unit]
Description=Sentinel EDR Anti-Tamper Watchdog

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'test -f /var/lib/sentinel/.authorized_stop && exit 0; systemctl is-active --quiet sentinel-agent.service || { systemctl enable sentinel-agent.service >/dev/null 2>&1 || true; systemctl start sentinel-agent.service >/dev/null 2>&1 || true; }'
`

const linuxWatchdogTimer = `[Unit]
Description=Sentinel EDR Anti-Tamper Watchdog Timer

[Timer]
OnBootSec=15s
OnUnitActiveSec=15s
AccuracySec=2s

[Install]
WantedBy=timers.target
`

func detectDebugger() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	return ParseLinuxTracerPID(string(data)) > 0
}

func applyPlatformHardening() bool {
	// Disable ptrace and core dumps for non-privileged processes.
	ok := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) == nil
	// Prefer keeping the EDR agent safe from the Linux OOM killer.
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("-900\n"), 0644)

	if os.Geteuid() == 0 && os.Getenv("INVOCATION_ID") != "" && !strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_TAMPER_PROTECT")), "false") {
		ensureLinuxSystemdHardening()
	}
	return ok
}

func ensureLinuxSystemdHardening() {
	_ = os.Chmod("/var/lib/sentinel", 0700)
	_ = os.Chmod("/opt/sentinel/certs", 0700)

	changed := false
	if writeFileIfDifferent("/etc/systemd/system/sentinel-agent.service.d/99-antitamper.conf", linuxAntiTamperDropIn, 0644) {
		changed = true
	}
	if writeFileIfDifferent("/etc/systemd/system/sentinel-watchdog.service", linuxWatchdogService, 0644) {
		changed = true
	}
	if writeFileIfDifferent("/etc/systemd/system/sentinel-watchdog.timer", linuxWatchdogTimer, 0644) {
		changed = true
	}
	if changed {
		_ = exec.Command("systemctl", "daemon-reload").Run()
		_ = exec.Command("systemctl", "enable", "--now", "sentinel-watchdog.timer").Run()
	}
}

func writeFileIfDifferent(path, content string, perm os.FileMode) bool {
	if existing, err := os.ReadFile(path); err == nil && string(existing) == content {
		return false
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return false
	}
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		return false
	}
	return true
}
