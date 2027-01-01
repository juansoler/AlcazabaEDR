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
