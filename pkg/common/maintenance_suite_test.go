package common

import (
	"testing"
	"time"
)

func TestMatchMaintenanceWindow_CronExpressionsAndRollover(t *testing.T) {
	tests := []struct {
		name     string
		window   MaintenanceWindow
		now      time.Time
		wantHits bool
	}{
		{
			name: "step */15 matches at 03:35 with 10m duration (triggered at 03:30)",
			window: MaintenanceWindow{
				ID: "mw-step", HostID: "*", ProcessPath: "/bin/sync",
				CronExpr: "*/15 3 * * *", DurationMinutes: 10, Enabled: true,
			},
			now:      time.Date(2026, 12, 9, 3, 35, 0, 0, time.UTC),
			wantHits: true,
		},
		{
			name: "step */15 does not match at 03:42 with 10m duration",
			window: MaintenanceWindow{
				ID: "mw-step", HostID: "*", ProcessPath: "/bin/sync",
				CronExpr: "*/15 3 * * *", DurationMinutes: 10, Enabled: true,
			},
			now:      time.Date(2026, 12, 9, 3, 42, 0, 0, time.UTC),
			wantHits: false,
		},
		{
			name: "range 2-4 hours matches at 04:10",
			window: MaintenanceWindow{
				ID: "mw-range", HostID: "*", ProcessPath: "/bin/sync",
				CronExpr: "0 2-4 * * *", DurationMinutes: 30, Enabled: true,
			},
			now:      time.Date(2026, 12, 9, 4, 10, 0, 0, time.UTC),
			wantHits: true,
		},
		{
			name: "comma list and weekday 7 as Sunday matches Sunday",
			window: MaintenanceWindow{
				ID: "mw-sun", HostID: "*", ProcessPath: "/bin/sync",
				CronExpr: "0 1,3 * * 7", DurationMinutes: 20, Enabled: true,
			},
			// 2026-12-13 is Sunday
			now:      time.Date(2026, 12, 13, 1, 15, 0, 0, time.UTC),
			wantHits: true,
		},
		{
			name: "midnight rollover 23:30 + 90m matches at 00:30 next day",
			window: MaintenanceWindow{
				ID: "mw-roll", HostID: "*", ProcessPath: "/bin/sync",
				CronExpr: "30 23 * * *", DurationMinutes: 90, Enabled: true,
			},
			now:      time.Date(2026, 12, 10, 0, 30, 0, 0, time.UTC),
			wantHits: true,
		},
		{
			name: "bounded cron respects StartsAt and EndsAt",
			window: MaintenanceWindow{
				ID: "mw-bounded", HostID: "*", ProcessPath: "/bin/sync",
				CronExpr: "0 2 * * *", DurationMinutes: 60, Enabled: true,
				StartsAt: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).Unix(),
				EndsAt:   time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC).Unix(),
			},
			now:      time.Date(2026, 12, 9, 2, 15, 0, 0, time.UTC),
			wantHits: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, got := MatchMaintenanceWindow([]MaintenanceWindow{tc.window}, WindowMatchInput{
				HostID:      "host-1",
				ProcessPath: "/bin/sync",
				Now:         tc.now,
			})
			if got != tc.wantHits {
				t.Fatalf("MatchMaintenanceWindow = %v, want %v", got, tc.wantHits)
			}
		})
	}
}

func TestMatchMaintenanceWindow_QuotaAndIdentityEdgeCases(t *testing.T) {
	now := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	base := MaintenanceWindow{
		ID: "mw-strict", HostID: "srv-1", Name: "Backup",
		ProcessPath:    `C:\Backup\veeam.exe`,
		ExpectedSHA256: "deadbeef",
		UserAccount:    `NT AUTHORITY\SYSTEM`,
		MaxCPUPercent:  85,
		MaxDiskMBps:    250,
		StartsAt:       now.Add(-time.Hour).Unix(),
		EndsAt:         now.Add(time.Hour).Unix(),
		Enabled:        true,
	}

	cases := []struct {
		name string
		mod  func(*MaintenanceWindow)
		in   WindowMatchInput
		want bool
	}{
		{
			name: "disk MB/s exceeded",
			in: WindowMatchInput{
				HostID: "srv-1", ProcessPath: `C:\Backup\veeam.exe`, SHA256: "deadbeef",
				UserAccount: `NT AUTHORITY\SYSTEM`, CPUPercent: 50, DiskMBps: 260, Now: now,
			},
			want: false,
		},
		{
			name: "sha256 mismatch",
			in: WindowMatchInput{
				HostID: "srv-1", ProcessPath: `C:\Backup\veeam.exe`, SHA256: "cafebabe",
				UserAccount: `NT AUTHORITY\SYSTEM`, CPUPercent: 50, DiskMBps: 100, Now: now,
			},
			want: false,
		},
		{
			name: "user account mismatch",
			in: WindowMatchInput{
				HostID: "srv-1", ProcessPath: `C:\Backup\veeam.exe`, SHA256: "deadbeef",
				UserAccount: "bob", CPUPercent: 50, DiskMBps: 100, Now: now,
			},
			want: false,
		},
		{
			name: "disabled window",
			mod:  func(w *MaintenanceWindow) { w.Enabled = false },
			in: WindowMatchInput{
				HostID: "srv-1", ProcessPath: `C:\Backup\veeam.exe`, SHA256: "deadbeef",
				UserAccount: `NT AUTHORITY\SYSTEM`, Now: now,
			},
			want: false,
		},
		{
			name: "wildcard host matches any host",
			mod:  func(w *MaintenanceWindow) { w.HostID = "*" },
			in: WindowMatchInput{
				HostID: "other-host", ProcessPath: `C:\Backup\veeam.exe`, SHA256: "deadbeef",
				UserAccount: `NT AUTHORITY\SYSTEM`, Now: now,
			},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := base
			if tc.mod != nil {
				tc.mod(&w)
			}
			_, got := MatchMaintenanceWindow([]MaintenanceWindow{w}, tc.in)
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestComputeCompositeRiskScore_MatrixAndDecodeNegative(t *testing.T) {
	tests := []struct {
		name      string
		signals   BehaviorSignals
		wantScore int
		wantSev   string
	}{
		{"empty", BehaviorSignals{}, 0, "low"},
		{"temp path only", BehaviorSignals{UserOrTempPath: true}, 15, "low"},
		{"disk + temp = 45 medium", BehaviorSignals{DiskWriteAnomaly: true, UserOrTempPath: true}, 45, "medium"},
		{"entropy burst single dir = 65 high", BehaviorSignals{EntropyBurst: true, DirsAffected: 1}, 65, "high"},
		{"entropy burst >=3 dirs = 85 critical", BehaviorSignals{EntropyBurst: true, DirsAffected: 3}, 85, "critical"},
		{"mass rename + unseen lineage = 70 high", BehaviorSignals{MassRename: true, UnseenLineage: true}, 70, "high"},
		{"ransom note + precursor = 95 critical", BehaviorSignals{RansomNoteMultiDir: true, PrecursorVSS: true}, 95, "critical"},
		{"maintenance suppresses CPU+disk but keeps entropy", BehaviorSignals{
			SustainedCPUAnomaly: true, DiskWriteAnomaly: true, EntropyBurst: true, MaintenanceWindowMatch: true,
		}, 65, "high"},
		{"capped at 100", BehaviorSignals{
			CanaryHit: true, EntropyBurst: true, DirsAffected: 5, MassRename: true, PrecursorVSS: true,
		}, 100, "critical"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			score, sev, _ := ComputeCompositeRiskScore(tc.signals)
			if score != tc.wantScore || sev != tc.wantSev {
				t.Fatalf("got (%d, %s), want (%d, %s)", score, sev, tc.wantScore, tc.wantSev)
			}
		})
	}

	// Negative DecodeBehaviorPayload cases
	if _, ok := DecodeBehaviorPayload("yara:not_beh"); ok {
		t.Fatal("expected false for non-beh prefix")
	}
	if _, ok := DecodeBehaviorPayload("beh:{invalid-json"); ok {
		t.Fatal("expected false for malformed JSON")
	}
}
