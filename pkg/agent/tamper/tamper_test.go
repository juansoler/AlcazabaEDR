package tamper

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGuard_ConfigTamperDetection(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.conf")
	if err := os.WriteFile(cfg, []byte("mode=enforce\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var got []TamperEvent
	g := NewGuard([]string{cfg}, func(ev TamperEvent) {
		got = append(got, ev)
	})
	st, evs := g.Check()
	if !st.ConfigProtected || len(evs) != 0 {
		t.Fatalf("expected clean initial check, got status=%+v events=%+v", st, evs)
	}

	if err := os.WriteFile(cfg, []byte("mode=disabled\n"), 0600); err != nil {
		t.Fatal(err)
	}
	st, evs = g.Check()
	if st.ConfigProtected {
		t.Fatalf("expected ConfigProtected=false after modification")
	}
	if len(evs) != 1 || evs[0].Kind != "config_modified" || len(got) != 1 {
		t.Fatalf("expected config_modified tamper event, got %+v", evs)
	}
}

func TestParseLinuxTracerPID(t *testing.T) {
	clean := "Name:\tsentinel-agent\nState:\tS (sleeping)\nTracerPid:\t0\n"
	if pid := ParseLinuxTracerPID(clean); pid != 0 {
		t.Fatalf("expected TracerPid=0, got %d", pid)
	}
	traced := "Name:\tsentinel-agent\nTracerPid:\t9876\n"
	if pid := ParseLinuxTracerPID(traced); pid != 9876 {
		t.Fatalf("expected TracerPid=9876, got %d", pid)
	}
}

func TestGuard_Harden(t *testing.T) {
	g := NewGuard(nil, nil)
	g.Harden()
	st := g.Status()
	if !st.DACLHardened {
		t.Fatalf("expected DACLHardened=true on supported host OS, got %+v", st)
	}
}
