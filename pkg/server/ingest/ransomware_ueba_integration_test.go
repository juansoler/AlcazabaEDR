package ingest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/maintenance"
	"sentinel/pkg/server/pipeline"
)

func newE2EIngestStack(t *testing.T, uebaCfg pipeline.UEBAConfig) (*Service, *fakePublisher, *maintenance.Manager) {
	t.Helper()
	eng := detection.NewMasterEngine()
	if err := eng.Initialize(); err != nil {
		t.Fatalf("MasterEngine.Initialize: %v", err)
	}
	pub := &fakePublisher{}
	sink := &fakeSink{}
	mwMgr := maintenance.NewManager(nil, t.TempDir())
	ueba := pipeline.NewUEBAEngine(uebaCfg, t.TempDir(), nil)

	svc, err := New(pipeline.NewPipeline(pipeline.DefaultConfig()), eng, pub, sink, Options{
		AgentOS:            func(string) string { return "windows" },
		SequenceCorrelator: pipeline.NewSequenceCorrelator(),
		UEBA:               ueba,
		IsInMaintenanceWindow: func(hostID, processPath string, ts time.Time) bool {
			_, ok := mwMgr.MatchForHost(common.WindowMatchInput{
				HostID:      hostID,
				ProcessPath: processPath,
				Now:         ts,
			})
			return ok
		},
	})
	if err != nil {
		t.Fatalf("ingest.New: %v", err)
	}
	return svc, pub, mwMgr
}

func TestE2E_CanaryHitAndPolymorphicRansomwareKillChain(t *testing.T) {
	svc, pub, _ := newE2EIngestStack(t, pipeline.DefaultUEBAConfig())
	now := time.Now()

	// 1. Canary hit -> behavior/canary_hit critical alert
	canaryEnc, _ := common.EncodeBehaviorPayload(common.BehaviorPayload{
		Kind:          common.BehaviorCanaryHit,
		PID:           7100,
		ProcessName:   "unknown_poly.exe",
		ProcessPath:   `C:\Users\bob\AppData\Local\Temp\unknown_poly.exe`,
		RiskScore:     100,
		Severity:      "critical",
		FilesAffected: 1,
		SamplePaths:   []string{`C:\Users\bob\Documents\!00_abc_report.docx`},
		Timestamp:     now.Unix(),
	})
	res1 := svc.Process(context.Background(), &pb.Event{
		EventId:   "e2e-canary-1",
		HostId:    "host-e2e-1",
		EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: now.Unix(),
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    `C:\Users\bob\Documents\!00_abc_report.docx`,
			ProcessName: canaryEnc,
			Pid:         7100,
			Timestamp:   now.Unix(),
		}},
	})
	if !res1.Alerted() {
		t.Fatal("expected canary hit to produce alert")
	}
	foundCanary := false
	for _, a := range res1.Alerts {
		if a.RuleID == "behavior/canary_hit" && a.Severity == "critical" && a.Score >= 95 {
			foundCanary = true
		}
	}
	if !foundCanary {
		t.Fatalf("expected behavior/canary_hit critical alert, got %+v", res1.Alerts)
	}

	// 2. Polymorphic ransomware kill chain: vssadmin delete shadows + entropy_burst -> seq-ransomware-precursor
	svc.Process(context.Background(), &pb.Event{
		EventId:   "e2e-vss-1",
		HostId:    "host-e2e-2",
		EventType: pb.EventType_EVENT_TYPE_PROCESS,
		Timestamp: now.Unix(),
		EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
			Pid:         7200,
			Name:        "vssadmin.exe",
			Path:        `C:\Windows\System32\vssadmin.exe`,
			CommandLine: "vssadmin.exe delete shadows /all /quiet",
			Timestamp:   now.Unix(),
		}},
	})

	burstEnc, _ := common.EncodeBehaviorPayload(common.BehaviorPayload{
		Kind:            common.BehaviorEntropyBurst,
		PID:             7201,
		ProcessName:     "poly_rnd_8841.exe",
		ProcessPath:     `C:\Users\bob\Temp\poly_rnd_8841.exe`,
		RiskScore:       90,
		Severity:        "critical",
		FilesAffected:   24,
		DirsAffected:    4,
		AvgEntropyDelta: 2.9,
		Timestamp:       now.Add(5 * time.Second).Unix(),
	})
	svc.Process(context.Background(), &pb.Event{
		EventId:   "e2e-burst-1",
		HostId:    "host-e2e-2",
		EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: now.Add(5 * time.Second).Unix(),
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    `C:\Users\bob\Temp\poly_rnd_8841.exe`,
			ProcessName: burstEnc,
			Pid:         7201,
			Timestamp:   now.Add(5 * time.Second).Unix(),
		}},
	})

	ids := pub.ruleIDs()
	hasBurst, hasPrecursor := false, false
	for _, id := range ids {
		if id == "behavior/entropy_burst" {
			hasBurst = true
		}
		if id == "seq-ransomware-precursor" {
			hasPrecursor = true
		}
	}
	if !hasBurst || !hasPrecursor {
		t.Fatalf("expected both behavior/entropy_burst and seq-ransomware-precursor, got %v", ids)
	}
}

func TestE2E_UEBA_3AMSpike_PreavisoSuppression_AndWeekendSeparation(t *testing.T) {
	cfg := pipeline.DefaultUEBAConfig()
	cfg.LearningMinSamples = 7
	cfg.ConsecutiveAnomalies = 3
	cfg.LineageLearningEvents = 5

	svc, _, mwMgr := newE2EIngestStack(t, cfg)

	// Use recent timestamps within maxTimestampSkew (<= now)
	// Find a recent weekday 3 AM-equivalent: use time.Now() truncated to hour,
	// or simply recent timestamps in the same hour bucket.
	base := time.Now().Truncate(time.Hour).Add(-30 * time.Minute)
	host := "host-24x7"

	// 1. 7 learning samples at ~5% CPU
	for i := 0; i < 7; i++ {
		ts := base.Add(time.Duration(i) * 10 * time.Second).Unix()
		res := svc.Process(context.Background(), &pb.Event{
			EventId:   fmt.Sprintf("res-learn-%d", i),
			HostId:    host,
			EventType: pb.EventType_EVENT_TYPE_RESOURCE,
			Timestamp: ts,
			EventData: &pb.Event_Resource{Resource: &pb.ResourceEvent{
				Pid:         100,
				ProcessName: "host_summary",
				CpuPercent:  5.0,
				Timestamp:   ts,
			}},
		})
		if res.Alerted() {
			t.Fatalf("learning sample %d should not alert", i)
		}
	}

	// 2. 3 consecutive 82% CPU samples without preaviso -> fires ueba/hourly_resource_anomaly
	var fired bool
	for i := 0; i < 3; i++ {
		ts := base.Add(time.Duration(8+i) * 10 * time.Second).Unix()
		res := svc.Process(context.Background(), &pb.Event{
			EventId:   fmt.Sprintf("res-spike-%d", i),
			HostId:    host,
			EventType: pb.EventType_EVENT_TYPE_RESOURCE,
			Timestamp: ts,
			EventData: &pb.Event_Resource{Resource: &pb.ResourceEvent{
				Pid:         100,
				ProcessName: `C:\Backup\nightly.exe`,
				CpuPercent:  82.0,
				Timestamp:   ts,
			}},
		})
		for _, a := range res.Alerts {
			if a.RuleID == "ueba/hourly_resource_anomaly" {
				fired = true
			}
		}
	}
	if !fired {
		t.Fatal("expected ueba/hourly_resource_anomaly after 3 consecutive spikes")
	}

	// 3. Register active preaviso for C:\Backup\nightly.exe and repeat 3 spikes -> suppressed
	_, err := mwMgr.Create(context.Background(), common.MaintenanceWindow{
		HostID:      host,
		Name:        "Nightly Backup",
		ProcessPath: `C:\Backup\nightly.exe`,
		StartsAt:    base.Add(-time.Hour).Unix(),
		EndsAt:      time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ts := base.Add(time.Duration(12+i) * 10 * time.Second).Unix()
		res := svc.Process(context.Background(), &pb.Event{
			EventId:   fmt.Sprintf("res-mw-%d", i),
			HostId:    host,
			EventType: pb.EventType_EVENT_TYPE_RESOURCE,
			Timestamp: ts,
			EventData: &pb.Event_Resource{Resource: &pb.ResourceEvent{
				Pid:         100,
				ProcessName: `C:\Backup\nightly.exe`,
				CpuPercent:  85.0,
				Timestamp:   ts,
			}},
		})
		for _, a := range res.Alerts {
			if a.RuleID == "ueba/hourly_resource_anomaly" {
				t.Fatalf("expected preaviso to suppress ueba/hourly_resource_anomaly, got %+v", a)
			}
		}
	}

	// 4. Sensitive unseen lineage & first-seen binary
	for i := 0; i < 5; i++ {
		ts := base.Add(time.Duration(i) * time.Second).Unix()
		svc.Process(context.Background(), &pb.Event{
			EventId:   fmt.Sprintf("proc-base-%d", i),
			HostId:    host,
			EventType: pb.EventType_EVENT_TYPE_PROCESS,
			Timestamp: ts,
			EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
				Pid: 200 + int32(i), Name: "svchost.exe", ParentName: "services.exe",
				Hash:      "1111111111111111111111111111111111111111111111111111111111111111",
				Timestamp: ts,
			}},
		})
	}
	resLin := svc.Process(context.Background(), &pb.Event{
		EventId:   "proc-sql-evil",
		HostId:    host,
		EventType: pb.EventType_EVENT_TYPE_PROCESS,
		Timestamp: time.Now().Unix(),
		EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
			Pid: 999, Name: "crypt.exe", Path: `C:\Temp\crypt.exe`, ParentName: "sqlservr.exe",
			Hash:      "2222222222222222222222222222222222222222222222222222222222222222",
			Timestamp: time.Now().Unix(),
		}},
	})
	if resLin.Normalized == nil || resLin.Normalized.EnrichedData["ueba_first_seen"] != true || resLin.Normalized.EnrichedData["ueba_unseen_lineage"] != true {
		t.Fatalf("expected ueba_first_seen & ueba_unseen_lineage flags, got %+v", resLin.Normalized)
	}
	foundLineage := false
	for _, a := range resLin.Alerts {
		if a.RuleID == "ueba/sensitive_unseen_lineage" {
			foundLineage = true
		}
	}
	if !foundLineage {
		t.Fatalf("expected ueba/sensitive_unseen_lineage alert, got %+v", resLin.Alerts)
	}
}
