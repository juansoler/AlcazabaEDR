package deception

import "testing"

func TestManager_RegisterTriggerRemove(t *testing.T) {
	mgr := NewManager()
	d := mgr.Register("ws-01", "dotenv_honeytoken", `C:\Users\alice\.env.backup.canary`, "DECOY-ABC123")
	it, ok := mgr.RecordInteraction(d.ID, "ws-01", "powershell.exe", 4242, "alice", "read")
	if !ok || it.Severity != "critical" {
		t.Fatalf("expected critical deception interaction, got ok=%v it=%+v", ok, it)
	}
	if !mgr.Remove(d.ID) {
		t.Fatal("expected remove to succeed")
	}
}
