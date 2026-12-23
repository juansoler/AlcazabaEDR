package detection

import (
	"context"
	"testing"
)

func TestEnsureAlertJEV_PopulatesStructuredEvidenceWithoutHallucination(t *testing.T) {
	alert := &Alert{
		ID:              "al-jev-1",
		RuleID:          "edr-007",
		RuleTitle:       "Credential Dumping Activity",
		Severity:        "critical",
		Description:     "Detects credential dumping tools and LSASS memory dumps",
		HostID:          "SRV-DC-01",
		EventID:         "evt-99",
		Score:           95,
		DetectionMethod: "sigma",
		Engine:          SigmaEngineName,
		Source:          RuleSourceBuiltin,
		Tags:            []string{"attack.credential_access", "attack.t1003.001"},
		EventData: map[string]interface{}{
			"pid":          8500,
			"process_name": "procdump64.exe",
			"path":         `C:\Temp\procdump64.exe`,
			"command_line": `procdump64.exe -accepteula -ma lsass.exe C:\Temp\mem.dmp`,
			"user":         `CORP\admin`,
		},
	}
	alert.MitreTechniques = ExtractMitreTechniques(alert.Tags)
	EnsureAlertJEV(alert)

	if alert.JEV == nil {
		t.Fatal("expected non-nil JEV decision record")
	}
	if alert.JEV.Classification != "malicious" {
		t.Fatalf("classification = %q, want malicious", alert.JEV.Classification)
	}
	if alert.JEV.Confidence != "high" && alert.JEV.Confidence != "very_high" {
		t.Fatalf("confidence = %q, want high or very_high", alert.JEV.Confidence)
	}
	if len(alert.JEV.ObservedEvidence) < 4 {
		t.Fatalf("expected >=4 observed facts, got %v", alert.JEV.ObservedEvidence)
	}
	if len(alert.JEV.RecommendedActions) == 0 {
		t.Fatal("expected actionable recommendations in JEV")
	}
	if alert.ScoreBreakdown == nil || alert.ScoreBreakdown.FinalScore != 95 {
		t.Fatalf("expected coherent score breakdown = 95, got %+v", alert.ScoreBreakdown)
	}
}

func TestSigma_NullCheckOnUnpopulatedSchemaFieldDoesNotFabricateMatch(t *testing.T) {
	rule := parseRule(t, `
title: Null OriginalFileName Check
id: test-null-unpopulated
level: high
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        OriginalFileName: null
    condition: selection
`)
	engine := engineWith(t, rule)
	alerts, err := engine.EvaluateEvent(context.Background(),
		processEvent("notepad.exe", `C:\Windows\System32\notepad.exe`, "notepad.exe", "explorer.exe"), "windows")
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts when checking null on unpopulated OriginalFileName, got %v", alertIDs(alerts))
	}
}
