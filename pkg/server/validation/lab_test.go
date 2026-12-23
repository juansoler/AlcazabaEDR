package validation

import (
	"testing"
)

func TestValidationLab_Report(t *testing.T) {
	corpus := DefaultValidationCorpus()
	report, err := RunCorpus(corpus)
	if err != nil {
		t.Fatalf("RunCorpus failed: %v", err)
	}
	t.Log("\n" + report.FormatMarkdown())
}

func TestValidationLab_QualityGates(t *testing.T) {
	report, err := RunCorpus(DefaultValidationCorpus())
	if err != nil {
		t.Fatalf("RunCorpus failed: %v", err)
	}

	if report.Precision < 0.95 {
		t.Errorf("Precision quality gate failed: got %.2f%%, want >= 95.00%% (FP=%d)", report.Precision*100, report.FP)
	}
	if report.Recall < 0.95 {
		t.Errorf("Recall quality gate failed: got %.2f%%, want >= 95.00%% (FN=%d)", report.Recall*100, report.FN)
	}
	if report.F1 < 0.95 {
		t.Errorf("F1-score quality gate failed: got %.2f%%, want >= 95.00%%", report.F1*100)
	}
	if report.FPR > 0.05 {
		t.Errorf("False Positive Rate gate failed: got %.2f%%, want <= 5.00%% (FP=%d)", report.FPR*100, report.FP)
	}

	for _, outcome := range report.Outcomes {
		for _, alert := range outcome.Alerts {
			if alert.JEV == nil || alert.JEV.Classification == "" || alert.JEV.Confidence == "" || len(alert.JEV.ObservedEvidence) == 0 {
				t.Errorf("alert %s (%s) in scenario %s missing complete JEV decision record: %+v",
					alert.ID, alert.RuleID, outcome.Scenario.ID, alert.JEV)
			}
		}
	}
}
