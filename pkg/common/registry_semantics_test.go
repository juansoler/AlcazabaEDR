package common

import (
	"testing"
	"time"
)

func TestRegistrySemantics_RegressionMicrophoneCameraEvent(t *testing.T) {
	in := RegistryEventInput{
		Operation:     "set",
		TargetObject:  `SOFTWARE\Microsoft\Windows Defender\microphone\Apps\Microsoft.WindowsCamera_8wekyb3d8bbwe`,
		WriterPID:     277968,
		WriterName:    "conhost.exe",
		ActivityClass: "legitimate",
	}

	cls := ClassifyRegistryEvent(in)
	if cls.SemanticCategory != RegCategoryPrivacyCapabilityCandidate {
		t.Fatalf("semantic_category = %q, want %q", cls.SemanticCategory, RegCategoryPrivacyCapabilityCandidate)
	}
	if cls.Persistence {
		t.Fatal("privacy capability event must not be classified as persistence")
	}
	if cls.DefenseEvasion {
		t.Fatal("privacy capability event must not be classified as defense_evasion")
	}
	if cls.InitialSeverity != "informational" {
		t.Fatalf("initial_severity = %q, want informational", cls.InitialSeverity)
	}
	if !cls.RequiresCorrelation {
		t.Fatal("expected requires_correlation=true")
	}
	if cls.EmitByDefault {
		t.Fatal("expected EmitByDefault=false for privacy capability candidate")
	}

	attr := VerifyRegistryAttribution(in)
	if attr.AttributionVerified {
		t.Fatal("conhost.exe + PID alone must not be marked attribution_verified=true")
	}
	if attr.ProcessIdentity != "unknown" {
		t.Fatalf("process_identity = %q, want unknown", attr.ProcessIdentity)
	}

	risk := AssessRegistryRisk(in, cls, attr, RegistryCorrelationContext{})
	if risk.Severity == "critical" || risk.Severity == "high" {
		t.Fatalf("severity = %q, must not be high/critical", risk.Severity)
	}
	if risk.ThreatRiskScore != nil {
		t.Fatalf("threat_risk_score = %v, want nil when attribution is unverified and no malicious indicators", *risk.ThreatRiskScore)
	}
	if len(risk.MitreTechniques) != 0 {
		t.Fatalf("mitre_techniques = %v, want empty (no automatic T1112)", risk.MitreTechniques)
	}
	if risk.ResponsePolicy == RegResponseContainReview || risk.ResponsePolicy == RegResponseAlert {
		t.Fatalf("response_policy = %q, must not trigger alert/containment", risk.ResponsePolicy)
	}
	if risk.DetectionConfidence < 90 {
		t.Fatalf("detection_confidence = %d, expected >= 90", risk.DetectionConfidence)
	}
	if !risk.RequiresCorrelation {
		t.Fatal("expected requires_correlation=true")
	}
	foundContextualNote := false
	for _, f := range risk.Factors {
		if f.Name == "activity_class_legitimate_contextual_only" && f.Delta == 0 {
			foundContextualNote = true
		}
	}
	if !foundContextualNote {
		t.Fatalf("expected activity_class_legitimate_contextual_only factor with delta=0, got %+v", risk.Factors)
	}
}

func TestRegistrySemantics_MatrixScenarios(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("2_camera_permission_change", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:    "set",
			TargetObject: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\Microsoft.WindowsCamera_8wekyb3d8bbwe`,
			ValueName:    "Value",
			NewData:      "Allow",
		}
		cls := ClassifyRegistryEvent(in)
		if cls.SemanticCategory != RegCategoryPrivacyCapabilityCandidate || cls.InitialSeverity != "informational" {
			t.Fatalf("unexpected camera classification: %+v", cls)
		}
	})

	t.Run("3_appx_install_config", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:    "create",
			TargetObject: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\ExampleApp`,
		}
		cls := ClassifyRegistryEvent(in)
		if cls.SemanticCategory != RegCategoryApplicationConfig || cls.InitialSeverity != "informational" {
			t.Fatalf("unexpected AppX classification: %+v", cls)
		}
	})

	t.Run("4_legitimate_run_key_signed_installer", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:           "set",
			TargetObject:        `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\ExampleUpdater`,
			WriterPID:           4000,
			WriterName:          "msiexec.exe",
			WriterImage:         `C:\Windows\System32\msiexec.exe`,
			WriterSignature:     "valid",
			WriterPublisher:     "Microsoft Corporation",
			WriterSHA256:        "abcd1234",
			WriterSID:           "S-1-5-18",
			ProcessCreationTime: now.Add(-10 * time.Second),
			EventTime:           now,
		}
		cls := ClassifyRegistryEvent(in)
		attr := VerifyRegistryAttribution(in)
		risk := AssessRegistryRisk(in, cls, attr, RegistryCorrelationContext{HasKnownGoodInstaller: true})
		if !attr.AttributionVerified {
			t.Fatalf("expected verified attribution, got %+v", attr)
		}
		if risk.ThreatRiskScore == nil || *risk.ThreatRiskScore > 25 {
			t.Fatalf("expected low risk for signed installer Run key, got %+v", risk)
		}
		if len(risk.MitreTechniques) != 0 {
			t.Fatalf("expected no MITRE technique for verified signed installer Run key, got %v", risk.MitreTechniques)
		}
	})

	t.Run("5_suspicious_run_key_unsigned_script", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:           "set",
			TargetObject:        `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater`,
			WriterPID:           5123,
			WriterName:          "powershell.exe",
			WriterImage:         `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			WriterSignature:     "unsigned",
			WriterSHA256:        "deadbeef",
			ProcessCreationTime: now.Add(-5 * time.Second),
			EventTime:           now,
		}
		cls := ClassifyRegistryEvent(in)
		attr := VerifyRegistryAttribution(in)
		risk := AssessRegistryRisk(in, cls, attr, RegistryCorrelationContext{HasSuspiciousScript: true, HasUnsignedWriter: true})
		if risk.ThreatRiskScore == nil || *risk.ThreatRiskScore < 70 {
			t.Fatalf("expected high risk >= 70, got %+v", risk)
		}
		if !risk.Persistence || len(risk.MitreEvidence) == 0 || risk.MitreEvidence[0].TechniqueID != "T1547.001" {
			t.Fatalf("expected T1547.001 persistence evidence, got %+v", risk)
		}
	})

	t.Run("6_malicious_service_creation", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:           "set",
			TargetObject:        `HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc\ImagePath`,
			NewData:             `C:\Users\Public\evil.exe`,
			WriterPID:           6000,
			WriterName:          "powershell.exe",
			WriterImage:         `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			WriterSignature:     "unsigned",
			ProcessCreationTime: now.Add(-2 * time.Second),
			EventTime:           now,
		}
		cls := ClassifyRegistryEvent(in)
		attr := VerifyRegistryAttribution(in)
		risk := AssessRegistryRisk(in, cls, attr, RegistryCorrelationContext{HasSuspiciousScript: true})
		if cls.SemanticCategory != RegCategoryServicePersistence {
			t.Fatalf("category = %q, want %q", cls.SemanticCategory, RegCategoryServicePersistence)
		}
		if !risk.Persistence || risk.ThreatRiskScore == nil || *risk.ThreatRiskScore < 65 {
			t.Fatalf("expected high-risk service persistence, got %+v", risk)
		}
	})

	t.Run("7_defender_exclusion_tampering", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:           "set",
			TargetObject:        `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp`,
			WriterPID:           7000,
			WriterName:          "powershell.exe",
			WriterImage:         `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			WriterSignature:     "unsigned",
			ProcessCreationTime: now.Add(-2 * time.Second),
			EventTime:           now,
		}
		cls := ClassifyRegistryEvent(in)
		attr := VerifyRegistryAttribution(in)
		risk := AssessRegistryRisk(in, cls, attr, RegistryCorrelationContext{HasExclusionAdded: true, HasSuspiciousScript: true})
		if cls.SemanticCategory != RegCategoryDefenderTampering {
			t.Fatalf("category = %q, want %q", cls.SemanticCategory, RegCategoryDefenderTampering)
		}
		if risk.Severity != "critical" || risk.ThreatRiskScore == nil || *risk.ThreatRiskScore < 90 {
			t.Fatalf("expected critical Defender tampering, got %+v", risk)
		}
	})

	t.Run("8_defender_protection_disabled_with_malicious_context", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:           "set",
			TargetObject:        `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`,
			ValueName:           "DisableRealtimeMonitoring",
			NewData:             "1",
			WriterPID:           8000,
			WriterName:          "reg.exe",
			WriterImage:         `C:\Windows\System32\reg.exe`,
			ProcessCreationTime: now.Add(-1 * time.Second),
			EventTime:           now,
		}
		cls := ClassifyRegistryEvent(in)
		attr := VerifyRegistryAttribution(in)
		risk := AssessRegistryRisk(in, cls, attr, RegistryCorrelationContext{HasDefenderDisabled: true, HasMaliciousProcess: true})
		if risk.Severity != "critical" || !risk.DefenseEvasion {
			t.Fatalf("expected critical defense_evasion, got %+v", risk)
		}
		if len(risk.MitreEvidence) < 2 {
			t.Fatalf("expected T1562.001 + T1112 with evasion context, got %+v", risk.MitreEvidence)
		}
	})

	t.Run("11_pid_reused", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:           "set",
			TargetObject:        `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Test`,
			WriterPID:           1234,
			WriterImage:         `C:\Windows\System32\notepad.exe`,
			ProcessCreationTime: now.Add(30 * time.Second),
			EventTime:           now,
		}
		attr := VerifyRegistryAttribution(in)
		if attr.AttributionVerified || !attr.PIDReused || attr.ProcessIdentity != "unknown" {
			t.Fatalf("expected PID reuse detection, got %+v", attr)
		}
	})

	t.Run("12_pid_disappeared", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:          "set",
			TargetObject:       `HKLM\SOFTWARE\Unknown\Key`,
			WriterPID:          9999,
			ProcessDisappeared: true,
		}
		attr := VerifyRegistryAttribution(in)
		if attr.AttributionVerified || !attr.ProcessDisappeared || attr.ProcessIdentity != "unknown" {
			t.Fatalf("expected disappeared PID handling, got %+v", attr)
		}
	})

	t.Run("13_unknown_attribution", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:    "set",
			TargetObject: `HKLM\SOFTWARE\Vendor\CustomKey`,
		}
		cls := ClassifyRegistryEvent(in)
		attr := VerifyRegistryAttribution(in)
		risk := AssessRegistryRisk(in, cls, attr, RegistryCorrelationContext{})
		if cls.SemanticCategory != RegCategoryUnknown {
			t.Fatalf("category = %q, want %q", cls.SemanticCategory, RegCategoryUnknown)
		}
		if attr.AttributionVerified || risk.ThreatRiskScore != nil {
			t.Fatalf("expected unverified attribution and nil threat_risk_score, got attr=%+v risk=%+v", attr, risk)
		}
		if !risk.RequiresInvestigation {
			t.Fatal("unknown registry event must require investigation")
		}
	})

	t.Run("15_legitimate_followed_by_malicious_correlation", func(t *testing.T) {
		in := RegistryEventInput{
			Operation:     "set",
			TargetObject:  `SOFTWARE\Microsoft\Windows Defender\microphone\Apps\Microsoft.WindowsCamera_8wekyb3d8bbwe`,
			WriterPID:     277968,
			WriterName:    "conhost.exe",
			ActivityClass: "legitimate",
		}
		cls := ClassifyRegistryEvent(in)
		attr := VerifyRegistryAttribution(in)
		// Correlated malicious activity escalates even a privacy_capability_candidate
		// because semantic categories are NOT absolute allowlists.
		risk := AssessRegistryRisk(in, cls, attr, RegistryCorrelationContext{
			HasMaliciousProcess:  true,
			HasDefenderDisabled:  true,
			HasPersistenceChain:  true,
			CorrelatedEventCount: 3,
		})
		if risk.ThreatRiskScore == nil || *risk.ThreatRiskScore < 60 {
			t.Fatalf("expected correlated malicious signals to escalate risk, got %+v", risk)
		}
		if risk.CorrelationConfidence < 70 {
			t.Fatalf("expected high correlation_confidence, got %d", risk.CorrelationConfidence)
		}
	})
}

func TestRegistrySemantics_20270101FalsePositives(t *testing.T) {
	tests := []struct {
		name     string
		in       RegistryEventInput
		wantCat  string
		wantEmit bool
	}{
		{
			name: "MsMpEng SpyNet self-write",
			in: RegistryEventInput{
				Operation:    "set",
				TargetObject: `SOFTWARE\Microsoft\Windows Defender\SpyNet`,
				WriterName:   "MsMpEng.exe",
			},
			wantCat:  RegCategoryWindowsInternal,
			wantEmit: false,
		},
		{
			name: "MsMpEng Reporting self-write",
			in: RegistryEventInput{
				Operation:    "set",
				TargetObject: `SOFTWARE\Microsoft\Windows Defender\Reporting`,
				WriterName:   "MsMpEng.exe",
			},
			wantCat:  RegCategoryWindowsInternal,
			wantEmit: false,
		},
		{
			name: "FipsAlgorithmPolicy internal state",
			in: RegistryEventInput{
				Operation:    "set",
				TargetObject: `REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa\FipsAlgorithmPolicy`,
				WriterName:   "svchost.exe",
			},
			wantCat:  RegCategoryWindowsInternal,
			wantEmit: false,
		},
		{
			name: "svchost FirewallRules sync",
			in: RegistryEventInput{
				Operation:    "delete",
				TargetObject: `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`,
				WriterName:   "svchost.exe",
			},
			wantCat:  RegCategoryWindowsInternal,
			wantEmit: false,
		},
		{
			name: "non-svchost FirewallPolicy change stays security_policy",
			in: RegistryEventInput{
				Operation:    "set",
				TargetObject: `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall`,
				WriterName:   "powershell.exe",
			},
			wantCat:  RegCategorySecurityPolicy,
			wantEmit: true,
		},
		{
			name: "Shell Folders generic ignored",
			in: RegistryEventInput{
				Operation:    "set",
				TargetObject: `REGISTRY\USER\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`,
			},
			wantCat:  RegCategoryUnknown,
			wantEmit: false,
		},
		{
			name: "Shell Folders Startup still persistence",
			in: RegistryEventInput{
				Operation:    "set",
				TargetObject: `REGISTRY\USER\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders\Startup`,
			},
			wantCat:  RegCategoryStartupPersistence,
			wantEmit: true,
		},
		{
			name: "Corrupted Frankenstein LSA FirewallRules path",
			in: RegistryEventInput{
				Operation:    "delete",
				TargetObject: `REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa\FirewallRules`,
				WriterName:   "svchost.exe",
			},
			wantCat:  RegCategoryWindowsInternal,
			wantEmit: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cls := ClassifyRegistryEvent(tt.in)
			if cls.SemanticCategory != tt.wantCat || cls.EmitByDefault != tt.wantEmit {
				t.Fatalf("got (cat=%q, emit=%v), want (cat=%q, emit=%v)", cls.SemanticCategory, cls.EmitByDefault, tt.wantCat, tt.wantEmit)
			}
		})
	}
}
