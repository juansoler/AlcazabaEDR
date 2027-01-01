package trust

import (
	"testing"

	agenttrust "sentinel/pkg/agent/trust"
)

func TestAssessFIM_OneDriveTrustedUpdate(t *testing.T) {
	ctx := &agenttrust.FIMTrustContext{
		TargetPath: `C:\Windows\System32\Tasks\OneDrive Per-Machine Standalone Update Task`,
		Signature: &agenttrust.SignatureInfo{
			Valid:       true,
			Publisher:   "Microsoft Corporation",
			ProductName: "Microsoft OneDrive",
		},
		Task: &agenttrust.TaskSemanticInfo{
			Author:       "Microsoft Corporation",
			ExecCommands: []string{`C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe`},
		},
		TrustScore: 100,
	}

	res := AssessFIM(ctx.TargetPath, "modified", ctx)
	if res.Decision != "trusted_update" || !res.SuppressAlert || res.MatchedProfile != "Microsoft OneDrive" {
		t.Fatalf("expected trusted_update suppression, got %+v", res)
	}
}

func TestAssessFIM_VetoesEvenWithHighScore(t *testing.T) {
	ctx := &agenttrust.FIMTrustContext{
		TargetPath: `C:\Windows\System32\Tasks\OneDrive Per-Machine Standalone Update Task`,
		Signature: &agenttrust.SignatureInfo{
			Valid:     true,
			Publisher: "Microsoft Corporation",
		},
		Task: &agenttrust.TaskSemanticInfo{
			Author:           "Microsoft Corporation",
			ExecCommands:     []string{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
			SuspiciousAction: true,
			SuspiciousReason: "scheduled task invokes script/LOLBin interpreter: powershell.exe",
		},
		TrustScore: 95,
	}

	res := AssessFIM(ctx.TargetPath, "modified", ctx)
	if res.Decision != "suspicious" || res.SuppressAlert || res.RecommendedSeverity != "critical" {
		t.Fatalf("expected critical suspicious veto, got %+v", res)
	}
}

func TestAssessFIM_InvalidSignatureNeverSuppressed(t *testing.T) {
	ctx := &agenttrust.FIMTrustContext{
		TargetPath: `C:\Windows\System32\Tasks\OneDrive Per-Machine Standalone Update Task`,
		Signature: &agenttrust.SignatureInfo{
			Valid: false,
			Error: "WinVerifyTrust status 0x800b0100",
		},
		Task: &agenttrust.TaskSemanticInfo{
			ExecCommands: []string{`C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe`},
		},
		TrustScore: 0,
	}

	res := AssessFIM(ctx.TargetPath, "modified", ctx)
	if res.Decision != "suspicious" || res.SuppressAlert {
		t.Fatalf("expected suspicious for invalid signature, got %+v", res)
	}
}

func TestAssessFIM_NilTaskWithValidSignatureDoesNotPanic(t *testing.T) {
	ctx := &agenttrust.FIMTrustContext{
		TargetPath: `C:\Windows\System32\Tasks\SomeTask`,
		Signature: &agenttrust.SignatureInfo{
			Valid:     true,
			Publisher: "Microsoft Corporation",
		},
		Task:       nil,
		TrustScore: 80,
	}

	res := AssessFIM(ctx.TargetPath, "modified", ctx)
	if res.SuppressAlert {
		t.Fatalf("must not suppress alert when Task is nil, got %+v", res)
	}
}

func TestAssessFIM_BuiltinCOMTaskSuppressionAndExecVeto(t *testing.T) {
	comCtx := &agenttrust.FIMTrustContext{
		TargetPath: `C:\Windows\System32\Tasks\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask`,
		Task: &agenttrust.TaskSemanticInfo{
			Author:       "Microsoft Corporation",
			ExecCommands: nil,
		},
	}
	res := AssessFIM(comCtx.TargetPath, "modified", comCtx)
	if res.Decision != "trusted_update" || !res.SuppressAlert {
		t.Fatalf("expected built-in COM task modification suppressed, got %+v", res)
	}

	hijackedCtx := &agenttrust.FIMTrustContext{
		TargetPath: comCtx.TargetPath,
		Task: &agenttrust.TaskSemanticInfo{
			Author:       "Microsoft Corporation",
			ExecCommands: []string{`C:\Users\Public\evil.exe`},
		},
	}
	resHijack := AssessFIM(hijackedCtx.TargetPath, "modified", hijackedCtx)
	if resHijack.SuppressAlert {
		t.Fatalf("hijacked COM task with <Exec> must NOT be suppressed, got %+v", resHijack)
	}
}
