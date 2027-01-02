package appcontrol

import (
	"path/filepath"
	"testing"

	"sentinel/pkg/common"
)

func TestEngine_BlocksPortablesAndInstallersAndProtectsOS(t *testing.T) {
	dir := t.TempDir()
	eng := NewEngine(dir, 9999)
	eng.removableFn = func(p string) bool { return p == `E:\usb_tool.exe` }

	p := common.DefaultAppControlPolicy()
	p.Mode = common.AppControlModeBlockUntrusted
	p.AllowedHashes = []string{"deadbeef"}
	p.BlockedNames = []string{"anydesk.exe"}
	if err := eng.SetPolicy(p); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		cand      ProcessCandidate
		wantAllow bool
		wantCat   string
	}{
		{
			name:      "portable unsigned exe in Downloads",
			cand:      ProcessCandidate{PID: 100, ProcessName: "game_portable.exe", FilePath: `C:\Users\alice\Downloads\game_portable.exe`},
			wantAllow: false, wantCat: "portable",
		},
		{
			name:      "portable linux binary in /tmp",
			cand:      ProcessCandidate{PID: 101, ProcessName: "scanner", FilePath: "/tmp/scanner"},
			wantAllow: false, wantCat: "portable",
		},
		{
			name:      "unauthorized msiexec install",
			cand:      ProcessCandidate{PID: 102, ProcessName: "msiexec.exe", FilePath: `C:\Windows\System32\msiexec.exe`, CommandLine: `msiexec.exe /i C:\Users\alice\Downloads\foo.msi /qn`},
			wantAllow: false, wantCat: "installer",
		},
		{
			name:      "unauthorized winget install",
			cand:      ProcessCandidate{PID: 103, ProcessName: "winget.exe", FilePath: `C:\Users\alice\AppData\Local\Microsoft\WindowsApps\winget.exe`, CommandLine: `winget install 7zip.7zip`},
			wantAllow: false, wantCat: "installer",
		},
		{
			name:      "unauthorized apt install",
			cand:      ProcessCandidate{PID: 104, ProcessName: "apt", FilePath: "/usr/bin/apt", CommandLine: "apt install nmap"},
			wantAllow: false, wantCat: "installer",
		},
		{
			name:      "standalone setup exe",
			cand:      ProcessCandidate{PID: 105, ProcessName: "chrome_setup.exe", FilePath: `C:\Users\alice\Downloads\chrome_setup.exe`},
			wantAllow: false, wantCat: "installer",
		},
		{
			name:      "USB removable drive binary",
			cand:      ProcessCandidate{PID: 106, ProcessName: "usb_tool.exe", FilePath: `E:\usb_tool.exe`},
			wantAllow: false, wantCat: "removable_drive",
		},
		{
			name:      "denylist blocks even in Program Files",
			cand:      ProcessCandidate{PID: 107, ProcessName: "AnyDesk.exe", FilePath: `C:\Program Files (x86)\AnyDesk\AnyDesk.exe`, SignedValid: true, Signer: "AnyDesk Software GmbH"},
			wantAllow: false, wantCat: "denylist",
		},
		{
			name:      "approved hash in Downloads allowed",
			cand:      ProcessCandidate{PID: 108, ProcessName: "approved.exe", FilePath: `C:\Users\alice\Downloads\approved.exe`, SHA256: "DEADBEEF"},
			wantAllow: true,
		},
		{
			name:      "trusted signed app in Program Files allowed",
			cand:      ProcessCandidate{PID: 109, ProcessName: "code.exe", FilePath: `C:\Program Files\Microsoft VS Code\Code.exe`, SignedValid: true, Signer: "Microsoft Corporation"},
			wantAllow: true,
		},
		{
			name:      "core OS svchost always allowed",
			cand:      ProcessCandidate{PID: 110, ProcessName: "svchost.exe", FilePath: `C:\Windows\System32\svchost.exe`},
			wantAllow: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.Evaluate(tc.cand)
			if dec.Allowed != tc.wantAllow {
				t.Fatalf("expected Allowed=%v, got %+v", tc.wantAllow, dec)
			}
			if !tc.wantAllow && dec.Category != tc.wantCat {
				t.Fatalf("expected Category=%s, got %+v", tc.wantCat, dec)
			}
		})
	}

	// Authorized Sentinel install window allows msiexec.
	eng.BeginAuthorizedInstall()
	decAuth := eng.Evaluate(ProcessCandidate{PID: 200, ProcessName: "msiexec.exe", FilePath: `C:\Windows\System32\msiexec.exe`, CommandLine: `msiexec.exe /i app.msi`})
	eng.EndAuthorizedInstall()
	if !decAuth.Allowed {
		t.Fatalf("expected authorized install window to allow msiexec, got %+v", decAuth)
	}

	// Audit mode never enforces kill.
	p.Mode = common.AppControlModeAudit
	_ = eng.SetPolicy(p)
	decAudit := eng.Evaluate(ProcessCandidate{PID: 201, ProcessName: "portable.exe", FilePath: `C:\Users\alice\Downloads\portable.exe`})
	if decAudit.Enforce || decAudit.Action != "audited" {
		t.Fatalf("expected audited non-enforced decision, got %+v", decAudit)
	}

	// Persistence round-trip.
	reloaded := NewEngine(filepath.Dir(eng.persistPath), 9999)
	if err := reloaded.LoadPersisted(); err != nil {
		t.Fatal(err)
	}
	if reloaded.GetPolicy().Mode != common.AppControlModeAudit {
		t.Fatalf("expected persisted audit mode, got %s", reloaded.GetPolicy().Mode)
	}
}

func TestEngine_StrictAllowlistAllowsLinuxSystemAndContainers(t *testing.T) {
	eng := NewEngine(t.TempDir(), 9999)
	p := common.DefaultAppControlPolicy()
	p.Mode = common.AppControlModeStrictAllowlist
	p.BlockedNames = []string{"anydesk"}
	if err := eng.SetPolicy(p); err != nil {
		t.Fatal(err)
	}

	if !ParseLinuxCgroupIsContainer("0::/system.slice/docker-0123456789abcdef.scope\n") {
		t.Fatalf("expected Docker cgroup to be recognized as container")
	}
	if !ParseLinuxCgroupIsContainer("0::/lxc.payload.110/ns/system.slice/docker-0123456789abcdef.scope\n") {
		t.Fatalf("expected Proxmox LXC payload cgroup to be recognized as container")
	}
	if ParseLinuxCgroupIsContainer("0::/user.slice/user-1000.slice/session-1.scope\n") {
		t.Fatalf("expected host user slice NOT to be recognized as container")
	}

	// Watchtower healthcheck inside container must be allowed under BOTH block_untrusted and strict_allowlist.
	for _, mode := range []string{common.AppControlModeBlockUntrusted, common.AppControlModeStrictAllowlist} {
		mp := common.DefaultAppControlPolicy()
		mp.Mode = mode
		if err := eng.SetPolicy(mp); err != nil {
			t.Fatal(err)
		}
		dec := eng.Evaluate(ProcessCandidate{
			PID: 15, ProcessName: "watchtower", FilePath: "/watchtower",
			CommandLine: "/watchtower --health-check", IsContainer: true, OS: "linux",
		})
		if !dec.Allowed {
			t.Fatalf("expected container /watchtower healthcheck ALLOWED in mode=%s, got %+v", mode, dec)
		}
	}
	if err := eng.SetPolicy(p); err != nil {
		t.Fatal(err)
	}

	allowed := []ProcessCandidate{
		{PID: 10, ProcessName: "runc", FilePath: "", CommandLine: "runc init", OS: "linux"},
		{PID: 11, ProcessName: "postgres", FilePath: "/usr/lib/postgresql/16/bin/postgres", CommandLine: "postgres: checkpointer", OS: "linux"},
		{PID: 12, ProcessName: "postgres", FilePath: "/usr/local/bin/postgres", IsContainer: true, OS: "linux"},
		{PID: 13, ProcessName: "node", FilePath: "/usr/local/bin/node", CommandLine: "node -e fetch('http://127.0.0.1:3000/')", IsContainer: true, OS: "linux"},
		{PID: 14, ProcessName: "python3.13", FilePath: "/usr/local/bin/python3.13", IsContainer: true, OS: "linux"},
		{PID: 15, ProcessName: "watchtower", FilePath: "/watchtower", CommandLine: "/watchtower --health-check", IsContainer: true, OS: "linux"},
		{PID: 16, ProcessName: "valkey-cli", FilePath: "/usr/local/bin/valkey-cli", CommandLine: "redis-cli ping", IsContainer: true, OS: "linux"},
		{PID: 17, ProcessName: "pickup", FilePath: "/usr/lib/postfix/sbin/pickup", CommandLine: "pickup -l -t unix -u -c", OS: "linux"},
		// Real-world v2.1.1 audit export cases: full path parent_name & Debian dracut-install
		{PID: 18, ProcessName: "watchtower", FilePath: "/watchtower", ParentName: "/usr/bin/containerd-shim-runc-v2", CommandLine: "/watchtower --health-check", OS: "linux"},
		{PID: 19, ProcessName: "dracut-install", FilePath: "/usr/lib/dracut/dracut-install", OS: "linux"},
	}
	for _, cand := range allowed {
		dec := eng.Evaluate(cand)
		if !dec.Allowed {
			t.Fatalf("expected Linux/container process %s (%s) ALLOWED in strict_allowlist, got %+v", cand.ProcessName, cand.FilePath, dec)
		}
	}

	blocked := []ProcessCandidate{
		{PID: 20, ProcessName: "app_portable_test", FilePath: "/tmp/app_portable_test", OS: "linux"},
		{PID: 21, ProcessName: "tool", FilePath: "/home/juan/Downloads/tool", OS: "linux"},
		{PID: 22, ProcessName: "apt", FilePath: "/usr/bin/apt", CommandLine: "apt install nmap", OS: "linux"},
		{PID: 23, ProcessName: "dpkg", FilePath: "/usr/bin/dpkg", CommandLine: "dpkg -i bad.deb", OS: "linux"},
		{PID: 24, ProcessName: "putty.exe", FilePath: `C:\Users\alice\Downloads\putty.exe`, OS: "windows"},
		{PID: 25, ProcessName: "winget.exe", FilePath: `C:\Users\alice\AppData\Local\Microsoft\WindowsApps\winget.exe`, CommandLine: "winget install 7zip.7zip", OS: "windows"},
		{PID: 26, ProcessName: "anydesk", FilePath: "/usr/bin/anydesk", OS: "linux"},
	}
	for _, cand := range blocked {
		dec := eng.Evaluate(cand)
		if dec.Allowed || !dec.Enforce {
			t.Fatalf("expected %s (%s) BLOCKED in strict_allowlist, got %+v", cand.ProcessName, cand.FilePath, dec)
		}
	}
}

func TestTranslateNTDevicePath(t *testing.T) {
	devMap := map[string]string{
		`\device\harddiskvolume2`: "C:",
	}
	got := TranslateNTDevicePath(`\Device\HarddiskVolume2\Program Files\docker\docker.exe`, devMap)
	want := `C:\Program Files\docker\docker.exe`
	if got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
	if got2 := TranslateNTDevicePath(`\??\C:\Users\Admin\Downloads\test.exe`, devMap); got2 != `C:\Users\Admin\Downloads\test.exe` {
		t.Fatalf("expected stripped \\??\\ prefix, got %q", got2)
	}
}

func TestDetectAgentTamperAttempt(t *testing.T) {
	const agentPID = uint32(4321)

	tamperCases := []ProcessCandidate{
		{PID: 100, ProcessName: "taskkill.exe", CommandLine: "taskkill /f /im sentinel-agent.exe"},
		{PID: 101, ProcessName: "taskkill", CommandLine: "taskkill /F /PID 4321"},
		{PID: 102, ProcessName: "schtasks.exe", CommandLine: `schtasks /delete /tn SentinelEDRAgent /f`},
		{PID: 103, ProcessName: "powershell.exe", CommandLine: "Stop-ScheduledTask -TaskName SentinelEDRAgent"},
		{PID: 104, ProcessName: "sc.exe", CommandLine: "sc stop sentinel-agent"},
		{PID: 105, ProcessName: "systemctl", CommandLine: "systemctl stop sentinel-agent"},
		{PID: 106, ProcessName: "systemctl", CommandLine: "systemctl disable sentinel-agent.service"},
		{PID: 107, ProcessName: "pkill", CommandLine: "pkill -9 sentinel-agent"},
		{PID: 108, ProcessName: "kill", CommandLine: "kill -9 4321"},
		{PID: 109, ProcessName: "rm", CommandLine: "rm -f /opt/sentinel/sentinel-agent"},
	}
	for _, tc := range tamperCases {
		if reason, hit := DetectAgentTamperAttempt(tc, agentPID); !hit || reason == "" {
			t.Fatalf("expected tamper detected for %s (%s), got hit=%v reason=%q", tc.ProcessName, tc.CommandLine, hit, reason)
		}
	}

	benignCases := []ProcessCandidate{
		{PID: agentPID, ProcessName: "sentinel-agent.exe", CommandLine: "sentinel-agent.exe"},
		{PID: 200, ProcessName: "kill", CommandLine: "kill -9 99999"},
		{PID: 201, ProcessName: "systemctl", CommandLine: "systemctl status nginx"},
		{PID: 202, ProcessName: "taskkill.exe", CommandLine: "taskkill /f /im notepad.exe"},
		{PID: 203, ProcessName: "powershell.exe", CommandLine: "Get-Process"},
	}
	for _, bc := range benignCases {
		if reason, hit := DetectAgentTamperAttempt(bc, agentPID); hit {
			t.Fatalf("expected benign NOT flagged for %s (%s), got %q", bc.ProcessName, bc.CommandLine, reason)
		}
	}
}
