package vuln

import "testing"

func TestEngine_CorrelateVerifyAndPatchDiff(t *testing.T) {
	eng := NewEngine()
	exp := eng.CorrelateExposure("CVE-2024-4577", ExposureContext{
		HostID:            "srv-php-01",
		PackageName:       "php-cgi",
		PackageVersion:    "8.2.19",
		FixedVersion:      "8.2.20",
		IsRunning:         true,
		IsInternetExposed: true,
		ExposedPort:       443,
		PrivilegeLevel:    "system",
		AssetCriticality:  0.9,
	})
	if exp.CES.Severity != "critical" {
		t.Fatalf("expected critical severity, got %s (%.2f)", exp.CES.Severity, exp.CES.Score)
	}
	if !eng.VerifyRemediation("srv-php-01", "php-cgi", "CVE-2024-4577", "8.2.20") {
		t.Fatal("expected remediation verification to mark exposure fixed")
	}
	sig := eng.AnalyzePatchDiff("Ubuntu", "openssh-server", "9.3p1", "9.8p1", "https://example.org/commit/1", "Fix unauthenticated command injection in handler")
	if sig == nil || sig.Pattern != "command_injection_fix" || len(sig.HuntingIndicators) == 0 {
		t.Fatalf("unexpected patch diff signal: %+v", sig)
	}
	summary := eng.Summary()
	if summary["fixed"] != 1 || summary["patch_signals"] != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}
