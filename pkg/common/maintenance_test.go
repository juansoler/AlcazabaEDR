package common

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"
)

func TestMatchMaintenanceWindow_OneShotAndConstraints(t *testing.T) {
	now := time.Date(2026, 12, 9, 3, 15, 0, 0, time.UTC)
	windows := []MaintenanceWindow{
		{
			ID:             "mw-1",
			HostID:         "host-a",
			Name:           "Nightly Backup",
			ProcessPath:    `C:\Tools\Backup\backup.exe`,
			ExpectedSHA256: "abc123",
			ExpectedSigner: "Veeam",
			UserAccount:    "SYSTEM",
			MaxCPUPercent:  90,
			MaxDiskMBps:    300,
			StartsAt:       now.Add(-30 * time.Minute).Unix(),
			EndsAt:         now.Add(30 * time.Minute).Unix(),
			Enabled:        true,
		},
	}

	// Exact match
	w, ok := MatchMaintenanceWindow(windows, WindowMatchInput{
		HostID:      "host-a",
		ProcessPath: `c:/tools/backup/backup.exe`,
		SHA256:      "ABC123",
		Signer:      "Veeam Software Group GmbH",
		SignedValid: true,
		UserAccount: "system",
		CPUPercent:  82,
		DiskMBps:    120,
		Now:         now,
	})
	if !ok || w == nil || w.ID != "mw-1" {
		t.Fatalf("expected match, got ok=%v w=%+v", ok, w)
	}

	// Wrong host
	if _, ok := MatchMaintenanceWindow(windows, WindowMatchInput{
		HostID:      "host-b",
		ProcessPath: `C:\Tools\Backup\backup.exe`,
		SHA256:      "abc123",
		Signer:      "Veeam",
		SignedValid: true,
		UserAccount: "SYSTEM",
		Now:         now,
	}); ok {
		t.Fatal("expected mismatch for wrong host")
	}

	// Unsigned binary when signer is required
	if _, ok := MatchMaintenanceWindow(windows, WindowMatchInput{
		HostID:      "host-a",
		ProcessPath: `C:\Tools\Backup\backup.exe`,
		SHA256:      "abc123",
		Signer:      "Veeam",
		SignedValid: false,
		UserAccount: "SYSTEM",
		Now:         now,
	}); ok {
		t.Fatal("expected mismatch when signature is invalid")
	}

	// Exceeds CPU quota
	if _, ok := MatchMaintenanceWindow(windows, WindowMatchInput{
		HostID:      "host-a",
		ProcessPath: `C:\Tools\Backup\backup.exe`,
		SHA256:      "abc123",
		Signer:      "Veeam",
		SignedValid: true,
		UserAccount: "SYSTEM",
		CPUPercent:  95,
		Now:         now,
	}); ok {
		t.Fatal("expected mismatch when CPU quota exceeded")
	}

	// Revoked window
	windows[0].RevokedAt = now.Unix()
	if _, ok := MatchMaintenanceWindow(windows, WindowMatchInput{
		HostID:      "host-a",
		ProcessPath: `C:\Tools\Backup\backup.exe`,
		SHA256:      "abc123",
		Signer:      "Veeam",
		SignedValid: true,
		UserAccount: "SYSTEM",
		Now:         now,
	}); ok {
		t.Fatal("expected mismatch when window is revoked")
	}
}

func TestMatchMaintenanceWindow_Cron(t *testing.T) {
	windows := []MaintenanceWindow{
		{
			ID:              "mw-cron",
			HostID:          "*",
			Name:            "2AM Daily Backup",
			ProcessPath:     "/usr/local/bin/restic",
			CronExpr:        "0 2 * * *",
			DurationMinutes: 90,
			Enabled:         true,
		},
	}

	inside := time.Date(2026, 12, 9, 2, 45, 0, 0, time.UTC)
	if _, ok := MatchMaintenanceWindow(windows, WindowMatchInput{
		HostID:      "linux-srv-1",
		ProcessPath: "/usr/local/bin/restic",
		Now:         inside,
	}); !ok {
		t.Fatal("expected cron window to match at 02:45")
	}

	outside := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	if _, ok := MatchMaintenanceWindow(windows, WindowMatchInput{
		HostID:      "linux-srv-1",
		ProcessPath: "/usr/local/bin/restic",
		Now:         outside,
	}); ok {
		t.Fatal("expected cron window not to match at 04:00")
	}
}

func TestMaintenancePayloadSigning(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	privHex := hex.EncodeToString(priv)

	payload := &MaintenanceSyncPayload{
		IssuedAt: time.Now().Unix(),
		Windows: []MaintenanceWindow{
			{ID: "mw-1", HostID: "*", Name: "Test", ProcessPath: "/bin/tar", Enabled: true},
		},
	}
	if err := SignMaintenancePayload(privHex, payload); err != nil {
		t.Fatal(err)
	}
	if !VerifyMaintenancePayload(pubHex, payload) {
		t.Fatal("expected valid signature")
	}

	// Tampering invalidates signature
	payload.Windows[0].ProcessPath = "/tmp/evil"
	if VerifyMaintenancePayload(pubHex, payload) {
		t.Fatal("expected tampered payload to fail verification")
	}
}

func TestMatchHostMaintenanceWindow(t *testing.T) {
	now := time.Date(2026, 12, 9, 3, 15, 0, 0, time.UTC)
	windows := []MaintenanceWindow{
		{
			ID:            "mw-host",
			HostID:        "host-a",
			Name:          "Nightly ETL",
			ProcessPath:   `C:\Tools\etl.exe`,
			MaxCPUPercent: 90,
			MaxDiskMBps:   200,
			StartsAt:      now.Add(-time.Hour).Unix(),
			EndsAt:        now.Add(time.Hour).Unix(),
			Enabled:       true,
		},
	}

	if w, ok := MatchHostMaintenanceWindow(windows, "host-a", now, 0, 150); !ok || w == nil || w.ID != "mw-host" {
		t.Fatalf("expected host match within disk quota, got ok=%v w=%+v", ok, w)
	}
	if _, ok := MatchHostMaintenanceWindow(windows, "host-a", now, 0, 250); ok {
		t.Fatal("expected mismatch when disk MB/s exceeds quota")
	}
	if _, ok := MatchHostMaintenanceWindow(windows, "host-b", now, 0, 100); ok {
		t.Fatal("expected mismatch for different host")
	}
	windows[0].RevokedAt = now.Unix()
	if _, ok := MatchHostMaintenanceWindow(windows, "host-a", now, 0, 100); ok {
		t.Fatal("expected mismatch for revoked window")
	}
}
