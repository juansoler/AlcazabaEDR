package identity

import (
	"fmt"
	"testing"
	"time"
)

func TestITDR_AllDetectors(t *testing.T) {
	eng := NewEngine()
	now := time.Now().UTC()

	// 1. Kerberoasting (5 distinct RC4 SPNs)
	var krbHits []IdentityAlert
	for i := 0; i < 5; i++ {
		krbHits = append(krbHits, eng.Ingest(IdentityEvent{
			Provider: "ad", Action: "krb_tgs", User: "alice", Encryption: "0x17",
			TargetSPN: fmt.Sprintf("MSSQLSvc/db%d.corp.local", i), Timestamp: now.Add(time.Duration(i) * time.Second),
		})...)
	}
	if len(krbHits) == 0 || krbHits[0].RuleID != "itdr/kerberoasting" {
		t.Fatalf("expected kerberoasting alert, got %+v", krbHits)
	}

	// 2. DCSync
	dcHits := eng.Ingest(IdentityEvent{
		Provider: "ad", Action: "ad_replication", User: "bob",
		ReplicationID: dcsyncGetChangesAllGUID, Timestamp: now,
	})
	if len(dcHits) != 1 || dcHits[0].RuleID != "itdr/dcsync" {
		t.Fatalf("expected dcsync alert, got %+v", dcHits)
	}

	// 3. Password spraying
	var sprayHits []IdentityAlert
	for i := 0; i < 6; i++ {
		sprayHits = append(sprayHits, eng.Ingest(IdentityEvent{
			Provider: "entra", Action: "login_fail", User: fmt.Sprintf("user%d", i),
			SourceIP: "203.0.113.9", Timestamp: now.Add(time.Duration(i) * time.Second),
		})...)
	}
	if len(sprayHits) == 0 || sprayHits[0].RuleID != "itdr/password_spray" {
		t.Fatalf("expected password_spray alert, got %+v", sprayHits)
	}

	// 4. Impossible travel (Madrid -> Tokyo in 1h)
	eng.Ingest(IdentityEvent{Provider: "okta", Action: "login_success", User: "carol", HasGeo: true, Lat: 40.4168, Lon: -3.7038, Timestamp: now})
	travelHits := eng.Ingest(IdentityEvent{Provider: "okta", Action: "login_success", User: "carol", HasGeo: true, Lat: 35.6762, Lon: 139.6503, Timestamp: now.Add(1 * time.Hour)})
	if len(travelHits) != 1 || travelHits[0].RuleID != "itdr/impossible_travel" {
		t.Fatalf("expected impossible_travel alert, got %+v", travelHits)
	}

	// 5. MFA fatigue
	for i := 0; i < 4; i++ {
		eng.Ingest(IdentityEvent{Provider: "entra", Action: "mfa_deny", User: "dave", Timestamp: now.Add(time.Duration(i) * time.Second)})
	}
	mfaHits := eng.Ingest(IdentityEvent{Provider: "entra", Action: "mfa_approve", User: "dave", Timestamp: now.Add(15 * time.Second)})
	if len(mfaHits) != 1 || mfaHits[0].RuleID != "itdr/mfa_fatigue" {
		t.Fatalf("expected mfa_fatigue alert, got %+v", mfaHits)
	}

	// 6. Benign normal login -> 0 FP
	clean := eng.Ingest(IdentityEvent{Provider: "entra", Action: "login_success", User: "eve", SourceIP: "10.0.0.5", HasGeo: true, Lat: 40.4168, Lon: -3.7038, Timestamp: now})
	if len(clean) != 0 {
		t.Fatalf("unexpected FP on benign login: %+v", clean)
	}
}
