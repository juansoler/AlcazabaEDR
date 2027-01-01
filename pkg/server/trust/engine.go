package trust

import (
	"path/filepath"
	"strings"

	agenttrust "sentinel/pkg/agent/trust"
)

// TrustProfile defines expected cryptographic and behavioral identity for legitimate updaters.
type TrustProfile struct {
	Product             string   `json:"product"`
	Publisher           string   `json:"publisher"`
	ExpectedTasks       []string `json:"expected_tasks"`
	ExpectedExecutables []string `json:"expected_executables"`
	ExpectedServices    []string `json:"expected_services,omitempty"`
}

// Assessment is the Risk Assessment Engine decision for a FIM event.
type Assessment struct {
	Decision            string   `json:"decision"` // "trusted_update", "needs_investigation", "suspicious", "default"
	SuppressAlert       bool     `json:"suppress_alert"`
	RecommendedSeverity string   `json:"recommended_severity,omitempty"`
	TrustScore          int      `json:"trust_score"`
	MatchedProfile      string   `json:"matched_profile,omitempty"`
	Reasons             []string `json:"reasons,omitempty"`
}

// BuiltinProfiles returns the core software trust profiles recognized by STUI.
func BuiltinProfiles() []TrustProfile {
	return []TrustProfile{
		{
			Product:             "Microsoft OneDrive",
			Publisher:           "Microsoft Corporation",
			ExpectedTasks:       []string{"OneDrive"},
			ExpectedExecutables: []string{"OneDriveStandaloneUpdater.exe", "OneDrive.exe"},
			ExpectedServices:    []string{"OneDrive Updater Service"},
		},
		{
			Product:             "Microsoft Edge",
			Publisher:           "Microsoft Corporation",
			ExpectedTasks:       []string{"MicrosoftEdgeUpdate"},
			ExpectedExecutables: []string{"MicrosoftEdgeUpdate.exe", "msedge.exe"},
			ExpectedServices:    []string{"edgeupdate", "edgeupdatem"},
		},
		{
			Product:             "Microsoft Defender",
			Publisher:           "Microsoft",
			ExpectedTasks:       []string{"Windows Defender"},
			ExpectedExecutables: []string{"MpCmdRun.exe", "MsMpEng.exe"},
			ExpectedServices:    []string{"WinDefend"},
		},
		{
			Product:             "Windows Update",
			Publisher:           "Microsoft",
			ExpectedTasks:       []string{"WindowsUpdate", "UsoClient", "MusNotification", "Scheduled Start", "Schedule Work", "UpdateOrchestrator"},
			ExpectedExecutables: []string{"UsoClient.exe", "wuauclt.exe", "MusNotification.exe"},
			ExpectedServices:    []string{"wuauserv", "UsoSvc"},
		},
		{
			Product:             "Google Chrome",
			Publisher:           "Google",
			ExpectedTasks:       []string{"GoogleUpdateTask", "GoogleUpdaterTask"},
			ExpectedExecutables: []string{"GoogleUpdate.exe", "GoogleUpdater.exe", "updater.exe"},
			ExpectedServices:    []string{"gupdate", "gupdatem"},
		},
		{
			Product:             "Microsoft Office",
			Publisher:           "Microsoft Corporation",
			ExpectedTasks:       []string{"Office"},
			ExpectedExecutables: []string{"OfficeClickToRun.exe", "OfficeC2RClient.exe"},
			ExpectedServices:    []string{"ClickToRunSvc"},
		},
	}
}

// AssessFIM evaluates STUI evidence for a FIM event and decides whether it is a
// verified legitimate update (suppressing the alert while keeping ClickHouse telemetry)
// or a suspicious/unverified change.
func AssessFIM(filePath, op string, ctx *agenttrust.FIMTrustContext) Assessment {
	if ctx == nil {
		return Assessment{Decision: "default"}
	}

	// Hard veto 1: suspicious task action (LOLBin, script, URL, temp path)
	if ctx.Task != nil && ctx.Task.SuspiciousAction {
		return Assessment{
			Decision:            "suspicious",
			SuppressAlert:       false,
			RecommendedSeverity: "critical",
			TrustScore:          0,
			Reasons:             append([]string{"veto: " + ctx.Task.SuspiciousReason}, ctx.Reasons...),
		}
	}

	// Known built-in Windows COM-handler maintenance tasks modified without any
	// <Exec> action (if an attacker injects <Exec>, ExecCommands becomes non-empty
	// and falls through to Hard Veto 1/2).
	if strings.EqualFold(op, "modified") && ctx.Task != nil && !ctx.Task.SuspiciousAction && len(ctx.Task.ExecCommands) == 0 && isBuiltinWindowsCOMTask(filePath) {
		return Assessment{
			Decision:       "trusted_update",
			SuppressAlert:  true,
			TrustScore:     ctx.TrustScore,
			MatchedProfile: "Windows Internal Maintenance Task",
			Reasons:        append([]string{"built-in Windows COM-handler maintenance task with no <Exec> action"}, ctx.Reasons...),
		}
	}

	// Hard veto 2: missing or invalid digital signature
	if ctx.Signature == nil || !ctx.Signature.Valid {
		reasons := append([]string(nil), ctx.Reasons...)
		if ctx.Signature != nil && ctx.Signature.Error != "" {
			reasons = append(reasons, "veto: invalid signature ("+ctx.Signature.Error+")")
		}
		return Assessment{
			Decision:            "suspicious",
			SuppressAlert:       false,
			RecommendedSeverity: "high",
			TrustScore:          0,
			Reasons:             reasons,
		}
	}

	// Only suppress when signature is valid AND path is coherent AND matches a known update profile
	exePath := ""
	if ctx.Task != nil && len(ctx.Task.ExecCommands) > 0 {
		exePath = ctx.Task.ExecCommands[0]
	}
	exeBase := strings.ToLower(filepath.Base(strings.ReplaceAll(exePath, `\`, "/")))
	taskBase := strings.ToLower(filepath.Base(strings.ReplaceAll(filePath, `\`, "/")))
	pubLower := strings.ToLower(ctx.Signature.Publisher)

	for _, prof := range BuiltinProfiles() {
		if !strings.Contains(pubLower, strings.ToLower(prof.Publisher)) {
			continue
		}
		taskMatch := false
		for _, t := range prof.ExpectedTasks {
			if strings.Contains(taskBase, strings.ToLower(t)) {
				taskMatch = true
				break
			}
		}
		exeMatch := false
		for _, e := range prof.ExpectedExecutables {
			if exeBase == strings.ToLower(e) {
				exeMatch = true
				break
			}
		}
		if taskMatch && exeMatch && agenttrust.IsCoherentWindowsProgramPath(exePath) {
			return Assessment{
				Decision:       "trusted_update",
				SuppressAlert:  true,
				TrustScore:     ctx.TrustScore,
				MatchedProfile: prof.Product,
				Reasons:        append([]string{"matched STUI profile: " + prof.Product}, ctx.Reasons...),
			}
		}
	}

	// Signed & coherent binary not matching a built-in profile -> lower severity, keep alert for visibility
	if ctx.TrustScore >= 70 {
		return Assessment{
			Decision:            "needs_investigation",
			SuppressAlert:       false,
			RecommendedSeverity: "low",
			TrustScore:          ctx.TrustScore,
			Reasons:             ctx.Reasons,
		}
	}

	return Assessment{
		Decision:            "needs_investigation",
		SuppressAlert:       false,
		RecommendedSeverity: "medium",
		TrustScore:          ctx.TrustScore,
		Reasons:             ctx.Reasons,
	}
}

func isBuiltinWindowsCOMTask(filePath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), "/", `\`))
	switch {
	case strings.HasSuffix(norm, `\windows\system32\tasks\microsoft\windows\softwareprotectionplatform\svcrestarttask`),
		strings.HasSuffix(norm, `\windows\system32\tasks\microsoft\windows\flighting\onesettings\refreshcache`),
		strings.HasSuffix(norm, `\windows\system32\tasks\microsoft\windows\installservice\smartretry`),
		strings.HasSuffix(norm, `\windows\system32\tasks\microsoft\windows\setup\pitrtask`),
		strings.HasSuffix(norm, `\windows\system32\tasks\microsoft\windows\updateorchestrator\schedule work`):
		return true
	default:
		return false
	}
}
