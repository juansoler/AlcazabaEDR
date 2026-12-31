package wazuh

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestCorrelator_AllRulesAndNoInflation(t *testing.T) {
	now := time.Now().UTC()

	cases := []struct {
		name     string
		a        Signal
		b        Signal
		wantRule string
		wantSev  string
	}{
		{
			name:     "FIM + execution",
			a:        Signal{ID: "w1", Platform: "wazuh", HostID: "h1", Timestamp: now, Category: "fim", Severity: "medium", Title: "FIM modified", FilePath: `C:\Temp\drop.exe`},
			b:        Signal{ID: "e1", Platform: "alcazaba", HostID: "h1", Timestamp: now.Add(5 * time.Second), Category: "process", Severity: "medium", Title: "Process started", FilePath: `C:\Temp\drop.exe`},
			wantRule: "corr-wazuh-fim-alcazaba-exec",
			wantSev:  "medium", // No artificial inflation just because 2 sources exist
		},
		{
			name:     "auth + discovery",
			a:        Signal{ID: "w2", Platform: "wazuh", HostID: "h2", Timestamp: now, Category: "authentication", Severity: "medium", Title: "Multiple SSH auth failures"},
			b:        Signal{ID: "e2", Platform: "alcazaba", HostID: "h2", Timestamp: now.Add(10 * time.Second), Category: "process", Severity: "low", Title: "Discovery whoami", ProcessName: "whoami"},
			wantRule: "corr-wazuh-auth-alcazaba-discovery",
			wantSev:  "medium",
		},
		{
			name:     "script + persistence",
			a:        Signal{ID: "e3", Platform: "alcazaba", HostID: "h3", Timestamp: now, Category: "process", Severity: "medium", Title: "Encoded PowerShell", ProcessName: "powershell.exe"},
			b:        Signal{ID: "w3", Platform: "wazuh", HostID: "h3", Timestamp: now.Add(20 * time.Second), Category: "persistence", Severity: "medium", Title: "Scheduled task created"},
			wantRule: "corr-alcazaba-script-wazuh-persistence",
			wantSev:  "high", // Verified multi-stage script+persistence chain
		},
		{
			name:     "CVE + exploit",
			a:        Signal{ID: "w4", Platform: "wazuh", HostID: "h4", Timestamp: now, Category: "vulnerability", Severity: "critical", CVE: "CVE-2026-1111", Title: "OpenSSH RCE"},
			b:        Signal{ID: "e4", Platform: "alcazaba", HostID: "h4", Timestamp: now.Add(15 * time.Second), Category: "virtual_patch", RuleID: "vpatch/vp-1", Severity: "high", Title: "Shell spawned"},
			wantRule: "corr-wazuh-cve-alcazaba-exploit",
			wantSev:  "critical",
		},
		{
			name:     "IOC network match",
			a:        Signal{ID: "w5", Platform: "wazuh", HostID: "h5", Timestamp: now, Category: "network", Severity: "high", DstIP: "203.0.113.50", Title: "Threat intel IP hit"},
			b:        Signal{ID: "e5", Platform: "alcazaba", HostID: "h5", Timestamp: now.Add(3 * time.Second), Category: "network", Severity: "medium", DstIP: "203.0.113.50", Title: "Outbound connection"},
			wantRule: "corr-ioc-network-match",
			wantSev:  "high",
		},
		{
			name:     "alert + UEBA",
			a:        Signal{ID: "w6", Platform: "wazuh", HostID: "h6", Timestamp: now, Category: "siem", Severity: "medium", Title: "Unusual sudo activity"},
			b:        Signal{ID: "e6", Platform: "alcazaba", HostID: "h6", Timestamp: now.Add(5 * time.Second), Category: "ueba", RuleID: "ueba/hourly_resource_anomaly", Severity: "low", Title: "CPU spike"},
			wantRule: "corr-wazuh-alert-alcazaba-ueba",
			wantSev:  "medium",
		},
		{
			name:     "cross-platform MITRE kill-chain",
			a:        Signal{ID: "w7", Platform: "wazuh", HostID: "h7", Timestamp: now, Category: "siem", Severity: "medium", Title: "Initial access", MitreTechniques: []string{"T1078"}},
			b:        Signal{ID: "e7", Platform: "alcazaba", HostID: "h7", Timestamp: now.Add(30 * time.Second), Category: "siem", Severity: "medium", Title: "Lateral movement", MitreTechniques: []string{"T1021"}},
			wantRule: "corr-cross-platform-killchain",
			wantSev:  "medium",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := NewCrossPlatformCorrelator(15*time.Minute, nil)
			c.Ingest(tc.a)
			matched := c.Ingest(tc.b)
			found := false
			for _, inc := range matched {
				if inc.CorrelationRule == tc.wantRule {
					found = true
					if inc.Severity != tc.wantSev {
						t.Fatalf("severity = %q, want %q", inc.Severity, tc.wantSev)
					}
					if len(inc.Timeline) != 2 || inc.Explanation == "" {
						t.Fatalf("expected 2 timeline items and explanation, got %+v", inc)
					}
				}
			}
			if !found {
				t.Fatalf("rule %q did not fire; got %+v", tc.wantRule, matched)
			}
		})
	}
}

func TestCorrelator_ConcurrentSafety(t *testing.T) {
	c := NewCrossPlatformCorrelator(15*time.Minute, nil)
	var wg sync.WaitGroup
	now := time.Now().UTC()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				c.Ingest(Signal{
					ID:        fmt.Sprintf("w-%d-%d", id, j),
					Platform:  "wazuh",
					HostID:    fmt.Sprintf("h-%d", id),
					Timestamp: now,
					Category:  "network",
					Severity:  "medium",
					DstIP:     "198.51.100.10",
					Title:     "Wazuh net",
				})
				c.Ingest(Signal{
					ID:        fmt.Sprintf("e-%d-%d", id, j),
					Platform:  "alcazaba",
					HostID:    fmt.Sprintf("h-%d", id),
					Timestamp: now.Add(time.Second),
					Category:  "network",
					Severity:  "medium",
					DstIP:     "198.51.100.10",
					Title:     "EDR net",
				})
			}
		}(i)
	}
	wg.Wait()
	if c.Count() == 0 {
		t.Fatal("expected correlated incidents")
	}
}

func BenchmarkCorrelator_Ingest(b *testing.B) {
	c := NewCrossPlatformCorrelator(15*time.Minute, nil)
	now := time.Now().UTC()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		platform := "wazuh"
		if i%2 == 1 {
			platform = "alcazaba"
		}
		c.Ingest(Signal{
			ID:        fmt.Sprintf("s-%d", i),
			Platform:  platform,
			HostID:    "bench-host",
			Timestamp: now,
			Category:  "network",
			Severity:  "medium",
			DstIP:     "203.0.113.1",
			Title:     "Bench signal",
		})
	}
}
