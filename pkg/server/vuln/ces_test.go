package vuln

import "testing"

func TestComputeCES_DistinguishesExposedPrivilegedFromDormant(t *testing.T) {
	adv := Advisory{
		CVEID:            "CVE-2024-6387",
		CVSSScore:        8.1,
		EPSSScore:        0.82,
		IsKEV:            true,
		RansomwareLinked: true,
		ExploitPublic:    true,
	}

	exposed := ComputeCES(adv, ExposureContext{
		HostID:            "web-01",
		PackageName:       "openssh-server",
		PackageVersion:    "9.3p1",
		FixedVersion:      "9.8p1",
		IsRunning:         true,
		IsInternetExposed: true,
		ExposedPort:       22,
		PrivilegeLevel:    "root",
		HasSecrets:        true,
		AssetCriticality:  0.9,
		LateralPathOpen:   true,
	})

	dormant := ComputeCES(adv, ExposureContext{
		HostID:            "lab-02",
		PackageName:       "openssh-server",
		PackageVersion:    "9.3p1",
		IsRunning:         false,
		IsInternetExposed: false,
		PrivilegeLevel:    "user",
		AssetCriticality:  0.2,
	})

	shielded := ComputeCES(adv, ExposureContext{
		HostID:              "web-01",
		PackageName:         "openssh-server",
		PackageVersion:      "9.3p1",
		IsRunning:           true,
		IsInternetExposed:   true,
		ExposedPort:         22,
		PrivilegeLevel:      "root",
		HasSecrets:          true,
		AssetCriticality:    0.9,
		LateralPathOpen:     true,
		CompensatingControl: "vpatch_block",
	})

	if exposed.Score < 80 || exposed.Severity != "critical" {
		t.Fatalf("expected critical exposed CES >= 80, got %.2f (%s)", exposed.Score, exposed.Severity)
	}
	if dormant.Score >= 35 {
		t.Fatalf("expected dormant CES < 35, got %.2f (%s)", dormant.Score, dormant.Severity)
	}
	if shielded.Score >= exposed.Score {
		t.Fatalf("expected vpatch_block to reduce CES: shielded=%.2f exposed=%.2f", shielded.Score, exposed.Score)
	}
}
