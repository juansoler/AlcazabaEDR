package common

import "testing"

func TestAppControlEncodeDecodeAndDefaults(t *testing.T) {
	p := DefaultAppControlPolicy()
	if p.Mode != AppControlModeOff || !p.BlockInstallers || !p.BlockPortableUserPaths {
		t.Fatalf("unexpected default policy: %+v", p)
	}
	if !IsValidAppControlMode(AppControlModeBlockUntrusted) || IsValidAppControlMode("invalid") {
		t.Fatalf("IsValidAppControlMode mismatch")
	}
	ev := AppControlEventPayload{
		EventID:     "appctl-1",
		HostID:      "WKSTN-01",
		Action:      "blocked",
		Category:    "portable",
		Reason:      "unsigned portable executable in Downloads",
		PID:         4321,
		ProcessName: "game_portable.exe",
		FilePath:    `C:\Users\alice\Downloads\game_portable.exe`,
		PolicyMode:  AppControlModeBlockUntrusted,
		Timestamp:   1700000000,
	}
	encoded, err := EncodeAppControlEvent(ev)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := DecodeAppControlEvent(encoded)
	if !ok || got.EventID != ev.EventID || got.Category != ev.Category || got.PID != ev.PID {
		t.Fatalf("round-trip mismatch: ok=%v got=%+v", ok, got)
	}
	if _, ok := DecodeAppControlEvent("not-appctl"); ok {
		t.Fatalf("expected false for unrelated prefix")
	}
}
