package common

import (
	"path/filepath"
	"strings"
	"time"
)

// Semantic categories for Windows registry modifications.
// These categories are contextual starting points, never absolute allowlists.
const (
	RegCategoryPrivacyCapability          = "privacy_capability"
	RegCategoryPrivacyCapabilityCandidate = "privacy_capability_candidate"
	RegCategoryApplicationConfig          = "application_configuration"
	RegCategoryWindowsInternal            = "windows_internal"
	RegCategoryStartupPersistence         = "startup_persistence"
	RegCategoryServicePersistence         = "service_persistence"
	RegCategorySecurityPolicy             = "security_policy"
	RegCategoryDefenderTampering          = "defender_tampering"
	RegCategorySecurityToolTampering      = "security_tool_tampering"
	RegCategoryUnknown                    = "unknown_registry"
)

// Response policies derived from contextual risk and attribution confidence.
const (
	RegResponseInform        = "inform"
	RegResponseInvestigate   = "investigate"
	RegResponseAlert         = "alert"
	RegResponseContainReview = "contain_review"
)

// RegistryEventInput captures normalized registry telemetry and optional
// enrichment metadata from native ETW, Sysmon (12/13/14), Security (4657/4688),
// and pipeline correlation.
type RegistryEventInput struct {
	Operation           string
	TargetObject        string
	ValueName           string
	ValueType           string
	OldData             string
	NewData             string
	RegistryView        string
	EventTime           time.Time
	TelemetrySource     string // e.g. "etw_kernel_registry", "sysmon_13", "security_4657"
	ActivityClass       string // pipeline signal only; never proof of legitimacy
	WriterPID           int
	WriterName          string
	WriterImage         string
	WriterSHA256        string
	WriterSignature     string // "valid", "invalid", "unsigned", ""
	WriterPublisher     string
	WriterCommandLine   string
	WriterSID           string
	WriterUser          string
	SessionID           string
	ParentPID           int
	ParentImage         string
	GrandparentImage    string
	ProcessCreationTime time.Time
	ExpectedCreateTime  time.Time
	ProcessDisappeared  bool
}

// RegistryCorrelationContext summarizes correlated endpoint signals observed
// around a registry modification.
type RegistryCorrelationContext struct {
	HasMaliciousProcess   bool
	HasSuspiciousScript   bool // PowerShell/wscript/mshta/reg.exe etc.
	HasDefenderDisabled   bool
	HasExclusionAdded     bool
	HasPersistenceChain   bool
	HasUnsignedWriter     bool
	HasKnownGoodInstaller bool
	CorrelatedEventCount  int
	CorrelatedSignals     []string
}

// RegistryClassification describes the provisional semantic meaning of a
// registry key/value change prior to risk scoring and response policy.
type RegistryClassification struct {
	Hive                 string   `json:"hive,omitempty"`
	NormalizedPath       string   `json:"normalized_path"`
	SemanticCategory     string   `json:"semantic_category"`
	Behavior             string   `json:"behavior"`
	Persistence          bool     `json:"persistence"`
	DefenseEvasion       bool     `json:"defense_evasion"`
	InitialSeverity      string   `json:"initial_severity"`
	RequiresCorrelation  bool     `json:"requires_correlation"`
	RequiresInvestigate  bool     `json:"requires_investigation"`
	EmitByDefault        bool     `json:"emit_by_default"`
	AgentDefaultSeverity string   `json:"agent_default_severity,omitempty"`
	Reasons              []string `json:"reasons,omitempty"`
}

// RegistryAttribution captures whether the reported writer process was
// actually verified with corroborating forensic fields.
type RegistryAttribution struct {
	AttributionVerified   bool     `json:"attribution_verified"`
	AttributionConfidence int      `json:"attribution_confidence"`
	ProcessIdentity       string   `json:"process_identity"`
	PIDReused             bool     `json:"pid_reused,omitempty"`
	ProcessDisappeared    bool     `json:"process_disappeared,omitempty"`
	Reason                string   `json:"reason"`
	Signals               []string `json:"signals,omitempty"`
}

// RegistryMitreEvidence justifies an ATT&CK technique assignment with
// confidence, evidence items and telemetry source.
type RegistryMitreEvidence struct {
	TechniqueID     string   `json:"technique_id"`
	TechniqueName   string   `json:"technique_name"`
	Tactic          string   `json:"tactic"`
	Confidence      int      `json:"confidence"`
	TelemetrySource string   `json:"telemetry_source"`
	Evidence        []string `json:"evidence"`
}

// RegistryRiskFactor records one transparent positive or negative scoring factor.
type RegistryRiskFactor struct {
	Name        string `json:"name"`
	Delta       int    `json:"delta"`
	Description string `json:"description"`
}

// RegistryRiskAssessment holds strictly separated confidence and risk scores
// plus justified MITRE mappings and a proportional response policy.
type RegistryRiskAssessment struct {
	DetectionConfidence   int                     `json:"detection_confidence"`
	ThreatRiskScore       *int                    `json:"threat_risk_score"`
	AttributionConfidence int                     `json:"attribution_confidence"`
	CorrelationConfidence int                     `json:"correlation_confidence"`
	Severity              string                  `json:"severity"`
	Persistence           bool                    `json:"persistence"`
	DefenseEvasion        bool                    `json:"defense_evasion"`
	RequiresCorrelation   bool                    `json:"requires_correlation"`
	RequiresInvestigation bool                    `json:"requires_investigation"`
	ResponsePolicy        string                  `json:"response_policy"`
	ResponseRationale     string                  `json:"response_rationale"`
	MitreEvidence         []RegistryMitreEvidence `json:"mitre_evidence,omitempty"`
	MitreTechniques       []string                `json:"mitre_techniques,omitempty"`
	Factors               []RegistryRiskFactor    `json:"factors,omitempty"`
}

var defenderPrivacyCapabilities = []string{
	"microphone",
	"webcam",
	"camera",
	"location",
	"contacts",
	"calendar",
	"callhistory",
	"email",
	"messaging",
	"radios",
	"sensors",
	"usb",
	"bluetooth",
	"appdiagnostics",
	"documentslibrary",
	"pictureslibrary",
	"videoslibrary",
	"broadfilesystemaccess",
	"graphicsCaptureProgrammatic",
	"graphicscapturewithoutborder",
}

var defenderTamperingSubkeys = []string{
	`\windows defender\exclusions\`,
	`\windows defender\real-time protection\`,
	`\windows defender\spynet\`,
	`\windows defender\features\`,
	`\windows defender\policy manager\`,
	`\windows defender\quarantine\`,
	`\windows defender security center\`,
	`\policies\microsoft\windows defender\`,
}

var defenderBenignFeatureSubkeys = []string{
	`\windows defender\features\scc\`,
	`\windows defender\features\updatecontrol`,
	`\windows defender\features\ulsmonitor`,
	`\windows defender\features\irisclient`,
}

var defenderSelfProcessNames = map[string]bool{
	"msmpeng.exe":               true,
	"mpcmdrun.exe":              true,
	"nissrv.exe":                true,
	"securityhealthservice.exe": true,
}

var benignLSASubkeys = []string{
	`\control\lsa\fipsalgorithmpolicy`,
	`\control\lsa\clienttelemetry`,
	`\control\lsa\sspicache`,
	`\control\lsa\audit`,
	`\control\lsa\kerberos`,
	`\winlogon\passwordexpirynotification`,
}

var defenderTamperingValues = map[string]bool{
	"disablerealtimemonitoring":        true,
	"disableantispyware":               true,
	"disableantivirus":                 true,
	"disablebehaviormonitoring":        true,
	"disableioavprotection":            true,
	"disablescriptscanning":            true,
	"disableblockatfirstseen":          true,
	"disableintrusionpreventionsystem": true,
	"disableonaccessprotection":        true,
	"disablescanOnrealtimeenable":      true,
	"disablescanonrealtimeenable":      true,
	"disablearchivesscanning":          true,
	"tamperprotection":                 true,
	"spynetreporting":                  true,
	"submitsamplesconsent":             true,
	"puaprotection":                    true,
	"exclusionpath":                    true,
	"exclusionprocess":                 true,
	"exclusionextension":               true,
	"exclusionipaddress":               true,
}

var securityToolTamperingMarkers = []string{
	`\image file execution options\`,
	`\appinit_dlls`,
	`\securityproviders\wdigest`,
	`\control\lsa`,
	`\winlogon`,
	`\safeboot\`,
}

var startupPersistenceMarkers = []string{
	`\currentversion\run\`,
	`\currentversion\runonce\`,
	`\currentversion\runservices\`,
	`\currentversion\runonceex\`,
	`\explorer\user shell folders\startup`,
	`\explorer\shell folders\startup`,
}

var suspiciousWriterNames = map[string]bool{
	"powershell.exe": true,
	"pwsh.exe":       true,
	"cmd.exe":        true,
	"wscript.exe":    true,
	"cscript.exe":    true,
	"mshta.exe":      true,
	"rundll32.exe":   true,
	"regsvr32.exe":   true,
	"reg.exe":        true,
	"wmic.exe":       true,
	"bitsadmin.exe":  true,
	"certutil.exe":   true,
	"schtasks.exe":   true,
}

var installerWriterNames = map[string]bool{
	"msiexec.exe":          true,
	"setup.exe":            true,
	"trustedinstaller.exe": true,
	"tiworker.exe":         true,
}

// NormalizeRegistryPath splits a Windows registry path into canonical hive
// (HKLM/HKCU/HKU/HKCR/HKCC when present) and normalized backslash path.
func NormalizeRegistryPath(raw string) (hive string, norm string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	s = strings.ReplaceAll(s, "/", `\`)
	upper := strings.ToUpper(s)

	switch {
	case strings.HasPrefix(upper, `\REGISTRY\MACHINE\`):
		hive = "HKLM"
		s = s[len(`\REGISTRY\MACHINE\`):]
	case strings.HasPrefix(upper, `HKEY_LOCAL_MACHINE\`):
		hive = "HKLM"
		s = s[len(`HKEY_LOCAL_MACHINE\`):]
	case strings.HasPrefix(upper, `HKLM\`):
		hive = "HKLM"
		s = s[len(`HKLM\`):]
	case strings.HasPrefix(upper, `\REGISTRY\USER\`):
		hive = "HKU"
		s = s[len(`\REGISTRY\USER\`):]
	case strings.HasPrefix(upper, `HKEY_USERS\`):
		hive = "HKU"
		s = s[len(`HKEY_USERS\`):]
	case strings.HasPrefix(upper, `HKU\`):
		hive = "HKU"
		s = s[len(`HKU\`):]
	case strings.HasPrefix(upper, `HKEY_CURRENT_USER\`):
		hive = "HKCU"
		s = s[len(`HKEY_CURRENT_USER\`):]
	case strings.HasPrefix(upper, `HKCU\`):
		hive = "HKCU"
		s = s[len(`HKCU\`):]
	case strings.HasPrefix(upper, `HKEY_CLASSES_ROOT\`):
		hive = "HKCR"
		s = s[len(`HKEY_CLASSES_ROOT\`):]
	case strings.HasPrefix(upper, `HKCR\`):
		hive = "HKCR"
		s = s[len(`HKCR\`):]
	case strings.HasPrefix(upper, `HKEY_CURRENT_CONFIG\`):
		hive = "HKCC"
		s = s[len(`HKEY_CURRENT_CONFIG\`):]
	case strings.HasPrefix(upper, `HKCC\`):
		hive = "HKCC"
		s = s[len(`HKCC\`):]
	}

	s = strings.TrimLeft(s, `\`)
	for strings.Contains(s, `\\`) {
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return hive, s
}

func isPrivacyCapabilityPath(lowerWithLeadingSlash, lowerValue string) (bool, string) {
	// Standard Windows CapabilityAccessManager privacy consent store.
	if strings.Contains(lowerWithLeadingSlash, `\capabilityaccessmanager\consentstore\`) {
		return true, "capability_access_manager_consent_store"
	}

	// Structural match for privacy/capability AppX permission subtrees under
	// \windows defender\<capability>\apps\<package> without relying on any
	// hardcoded package name exception.
	if idx := strings.Index(lowerWithLeadingSlash, `\windows defender\`); idx >= 0 {
		rest := lowerWithLeadingSlash[idx+len(`\windows defender\`):]
		for _, capName := range defenderPrivacyCapabilities {
			prefix := strings.ToLower(capName) + `\apps\`
			if strings.HasPrefix(rest, prefix) || rest == strings.ToLower(capName)+`\apps` {
				return true, "windows_defender_privacy_capability_subtree"
			}
		}
	}

	// AppX privacy capability value changes under ConsentStore or privacy keys.
	if (strings.Contains(lowerWithLeadingSlash, `\microphone\`) ||
		strings.Contains(lowerWithLeadingSlash, `\webcam\`) ||
		strings.Contains(lowerWithLeadingSlash, `\camera\`)) &&
		(strings.Contains(lowerWithLeadingSlash, `\apps\`) || lowerValue == "value" || lowerValue == "lastusedtimestart" || lowerValue == "lastusedtimestop") {
		return true, "app_privacy_permission_path"
	}

	return false, ""
}

// IsCorruptedRegistryPath reports whether a normalized lower-case registry path
// exhibits impossible Frankenstein joins caused by stale ETW KCB KeyObject reuse.
func IsCorruptedRegistryPath(normLower string) bool {
	if strings.Contains(normLower, `\control\lsa\`) {
		for _, bad := range []string{`firewallrules`, `certificates\`, `ulsmonitor`, `clienttelemetry`, `catalog_entries`, `\apps\`} {
			if strings.Contains(normLower, bad) {
				return true
			}
		}
	}
	if strings.Contains(normLower, `\windows defender\features\`) {
		for _, bad := range []string{`ulsmonitor`, `irisclient`, `\apps\`} {
			if strings.Contains(normLower, bad) {
				return true
			}
		}
	}
	if strings.Contains(normLower, `\shell folders\location\apps\`) {
		return true
	}
	return false
}

func registryWriterBaseName(in RegistryEventInput) string {
	writerBase := strings.ToLower(strings.TrimSpace(in.WriterName))
	if in.WriterImage != "" {
		writerBase = strings.ToLower(filepath.Base(strings.ReplaceAll(in.WriterImage, `\`, "/")))
	}
	return writerBase
}

func isDefenderTamperingPath(lowerWithLeadingSlash, lowerValue string) (bool, string) {
	// Exclude known benign telemetry/UI subkeys under Features unless a
	// protection value itself is being modified.
	if lowerValue == "" || !defenderTamperingValues[lowerValue] {
		for _, benign := range defenderBenignFeatureSubkeys {
			if strings.Contains(lowerWithLeadingSlash, benign) {
				return false, ""
			}
		}
	}

	// Explicit Defender tampering subtrees (exclusions, RTP, Spynet, policies, etc.).
	for _, marker := range defenderTamperingSubkeys {
		if strings.Contains(lowerWithLeadingSlash, marker) ||
			strings.HasSuffix(lowerWithLeadingSlash, strings.TrimSuffix(marker, `\`)) {
			return true, "defender_protection_or_policy_subtree"
		}
	}

	// Direct modification of known Defender protection/exclusion values anywhere
	// under Windows Defender.
	if strings.Contains(lowerWithLeadingSlash, `\windows defender\`) && lowerValue != "" {
		if defenderTamperingValues[lowerValue] {
			return true, "defender_protection_value"
		}
	}

	return false, ""
}

func isAppXOrAppConfigPath(lowerWithLeadingSlash string) (bool, string) {
	if strings.Contains(lowerWithLeadingSlash, `\currentversion\appx\`) ||
		strings.Contains(lowerWithLeadingSlash, `\appxalluserstore\`) ||
		strings.Contains(lowerWithLeadingSlash, `\activatableclassid\`) {
		return true, "appx_registration_or_config"
	}
	if strings.HasPrefix(lowerWithLeadingSlash, `\software\classes\`) ||
		strings.Contains(lowerWithLeadingSlash, `\software\classes\.`) {
		return true, "application_class_configuration"
	}
	return false, ""
}

// ClassifyRegistryEvent performs contextual semantic classification of a
// registry modification without relying solely on broad substring matches.
func ClassifyRegistryEvent(in RegistryEventInput) RegistryClassification {
	hive, norm := NormalizeRegistryPath(in.TargetObject)
	if norm == "" {
		return RegistryClassification{
			SemanticCategory:    RegCategoryUnknown,
			Behavior:            "unknown_registry_modification",
			InitialSeverity:     "informational",
			RequiresCorrelation: true,
			RequiresInvestigate: true,
			EmitByDefault:       false,
			Reasons:             []string{"empty_registry_path"},
		}
	}

	lowerPath := strings.ToLower(norm)
	lowerSlash := `\` + lowerPath
	lowerVal := strings.ToLower(strings.TrimSpace(in.ValueName))
	if lowerVal == "" && strings.Contains(lowerPath, `\`) {
		lastSeg := lowerPath[strings.LastIndex(lowerPath, `\`)+1:]
		if defenderTamperingValues[lastSeg] {
			lowerVal = lastSeg
		}
	}
	writerBase := registryWriterBaseName(in)

	// 0. Corrupted Frankenstein paths from stale ETW KeyObject handles.
	if IsCorruptedRegistryPath(lowerSlash) {
		return RegistryClassification{
			Hive:                hive,
			NormalizedPath:      norm,
			SemanticCategory:    RegCategoryWindowsInternal,
			Behavior:            "corrupted_etw_key_path",
			InitialSeverity:     "informational",
			RequiresCorrelation: false,
			RequiresInvestigate: false,
			EmitByDefault:       false,
			Reasons:             []string{"corrupted_stale_handle_path"},
		}
	}

	// 0b. Defender's own processes maintaining Defender state, internal IFEO
	// entry, or Winlogon notification state.
	if defenderSelfProcessNames[writerBase] &&
		(strings.Contains(lowerSlash, `\windows defender\`) ||
			strings.Contains(lowerSlash, `\image file execution options\defenderagentscan.exe`) ||
			strings.Contains(lowerSlash, `\winlogon`)) {
		return RegistryClassification{
			Hive:                hive,
			NormalizedPath:      norm,
			SemanticCategory:    RegCategoryWindowsInternal,
			Behavior:            "defender_self_maintenance",
			InitialSeverity:     "informational",
			RequiresCorrelation: false,
			RequiresInvestigate: false,
			EmitByDefault:       false,
			Reasons:             []string{"defender_self_process:" + writerBase},
		}
	}

	// 0c. Routine LSA / Winlogon internal subtrees.
	for _, benign := range benignLSASubkeys {
		if strings.Contains(lowerSlash, benign) {
			return RegistryClassification{
				Hive:                hive,
				NormalizedPath:      norm,
				SemanticCategory:    RegCategoryWindowsInternal,
				Behavior:            "lsa_or_winlogon_internal_state",
				InitialSeverity:     "informational",
				RequiresCorrelation: false,
				RequiresInvestigate: false,
				EmitByDefault:       false,
				Reasons:             []string{"benign_lsa_or_winlogon_subtree"},
			}
		}
	}

	// 1. Privacy / Capability permissions MUST be evaluated before broad
	// "\windows defender\" matching so AppX microphone/camera keys are not
	// misclassified as Defender tampering or persistence.
	if ok, reason := isPrivacyCapabilityPath(lowerSlash, lowerVal); ok {
		return RegistryClassification{
			Hive:                 hive,
			NormalizedPath:       norm,
			SemanticCategory:     RegCategoryPrivacyCapabilityCandidate,
			Behavior:             "application_permission_change",
			Persistence:          false,
			DefenseEvasion:       false,
			InitialSeverity:      "informational",
			RequiresCorrelation:  true,
			RequiresInvestigate:  false,
			EmitByDefault:        false,
			AgentDefaultSeverity: "informational",
			Reasons:              []string{reason},
		}
	}

	// 2. Actual Windows Defender tampering (exclusions, RTP, Spynet, policies, protection values).
	if ok, reason := isDefenderTamperingPath(lowerSlash, lowerVal); ok {
		return RegistryClassification{
			Hive:                 hive,
			NormalizedPath:       norm,
			SemanticCategory:     RegCategoryDefenderTampering,
			Behavior:             "defender_configuration_modification",
			Persistence:          false,
			DefenseEvasion:       false, // proven by risk/evidence, not assumed
			InitialSeverity:      "high",
			RequiresCorrelation:  true,
			RequiresInvestigate:  true,
			EmitByDefault:        true,
			AgentDefaultSeverity: "critical",
			Reasons:              []string{reason},
		}
	}

	// 3. Other security tool tampering / hijacking locations.
	for _, marker := range securityToolTamperingMarkers {
		if strings.Contains(lowerSlash, marker) {
			sev := "critical"
			cat := RegCategorySecurityToolTampering
			behavior := "security_control_hijack_candidate"
			if marker == `\winlogon` || marker == `\safeboot\` {
				sev = "high"
				behavior = "boot_or_logon_configuration_change"
			}
			return RegistryClassification{
				Hive:                 hive,
				NormalizedPath:       norm,
				SemanticCategory:     cat,
				Behavior:             behavior,
				Persistence:          false,
				DefenseEvasion:       false,
				InitialSeverity:      sev,
				RequiresCorrelation:  true,
				RequiresInvestigate:  true,
				EmitByDefault:        true,
				AgentDefaultSeverity: sev,
				Reasons:              []string{"matched_security_or_hijack_location:" + strings.Trim(marker, `\`)},
			}
		}
	}

	// 4. Policies\System (UAC / security policy tampering).
	if strings.Contains(lowerSlash, `\policies\system`) {
		return RegistryClassification{
			Hive:                 hive,
			NormalizedPath:       norm,
			SemanticCategory:     RegCategorySecurityPolicy,
			Behavior:             "security_policy_modification",
			Persistence:          false,
			DefenseEvasion:       false,
			InitialSeverity:      "medium",
			RequiresCorrelation:  true,
			RequiresInvestigate:  true,
			EmitByDefault:        true,
			AgentDefaultSeverity: "critical",
			Reasons:              []string{"policies_system_subtree"},
		}
	}

	// 5. Startup Persistence (Run / RunOnce / RunServices / Shell Folders).
	lowerSlashEnd := lowerSlash + `\`
	for _, marker := range startupPersistenceMarkers {
		if strings.Contains(lowerSlashEnd, marker) || strings.HasSuffix(lowerSlash, strings.TrimSuffix(marker, `\`)) {
			return RegistryClassification{
				Hive:                 hive,
				NormalizedPath:       norm,
				SemanticCategory:     RegCategoryStartupPersistence,
				Behavior:             "startup_entry_modification",
				Persistence:          false, // only confirmed after context/risk evaluation
				DefenseEvasion:       false,
				InitialSeverity:      "medium",
				RequiresCorrelation:  true,
				RequiresInvestigate:  true,
				EmitByDefault:        true,
				AgentDefaultSeverity: "high",
				Reasons:              []string{"matched_startup_key:" + strings.Trim(marker, `\`)},
			}
		}
	}

	// 6. Services / Drivers persistence and Firewall policy.
	if idx := strings.Index(lowerSlash, `\services\`); idx >= 0 {
		rest := strings.Trim(lowerSlash[idx+len(`\services\`):], `\`)
		return classifyServiceSubtree(hive, norm, in.Operation, rest, writerBase)
	}

	// 7. AppX registration and application configuration.
	if ok, reason := isAppXOrAppConfigPath(lowerSlash); ok {
		return RegistryClassification{
			Hive:                 hive,
			NormalizedPath:       norm,
			SemanticCategory:     RegCategoryApplicationConfig,
			Behavior:             "application_configuration_change",
			Persistence:          false,
			DefenseEvasion:       false,
			InitialSeverity:      "informational",
			RequiresCorrelation:  true,
			RequiresInvestigate:  false,
			EmitByDefault:        false,
			AgentDefaultSeverity: "informational",
			Reasons:              []string{reason},
		}
	}

	// 8. Non-tampering generic "\windows defender\" subkeys (internal state/unknown).
	// Never whitelist blindly: mark as windows_internal / requires_correlation.
	if strings.Contains(lowerSlash, `\windows defender\`) {
		return RegistryClassification{
			Hive:                 hive,
			NormalizedPath:       norm,
			SemanticCategory:     RegCategoryWindowsInternal,
			Behavior:             "defender_internal_state_change",
			Persistence:          false,
			DefenseEvasion:       false,
			InitialSeverity:      "low",
			RequiresCorrelation:  true,
			RequiresInvestigate:  true,
			EmitByDefault:        false,
			AgentDefaultSeverity: "low",
			Reasons:              []string{"unclassified_windows_defender_subtree_requires_correlation"},
		}
	}

	// 9. Unknown registry keys are never treated as legitimate by default.
	return RegistryClassification{
		Hive:                 hive,
		NormalizedPath:       norm,
		SemanticCategory:     RegCategoryUnknown,
		Behavior:             "unknown_registry_modification",
		Persistence:          false,
		DefenseEvasion:       false,
		InitialSeverity:      "low",
		RequiresCorrelation:  true,
		RequiresInvestigate:  true,
		EmitByDefault:        false,
		AgentDefaultSeverity: "low",
		Reasons:              []string{"unclassified_registry_path"},
	}
}

func classifyServiceSubtree(hive, norm, op, rest, writerBase string) RegistryClassification {
	if rest == "" {
		return RegistryClassification{
			Hive:                hive,
			NormalizedPath:      norm,
			SemanticCategory:    RegCategoryWindowsInternal,
			Behavior:            "service_root_access",
			InitialSeverity:     "informational",
			RequiresCorrelation: true,
			EmitByDefault:       false,
			Reasons:             []string{"empty_service_subpath"},
		}
	}

	// High-volume internal Windows service state/counter subtrees.
	if rest == `sharedaccess\epoch` || strings.HasPrefix(rest, `sharedaccess\epoch\`) {
		return RegistryClassification{
			Hive:                hive,
			NormalizedPath:      norm,
			SemanticCategory:    RegCategoryWindowsInternal,
			Behavior:            "service_internal_state_change",
			InitialSeverity:     "informational",
			RequiresCorrelation: false,
			EmitByDefault:       false,
			Reasons:             []string{"sharedaccess_epoch_state"},
		}
	}
	for _, noise := range []string{`\performance`, `\counters`, `\statistics`, `\state`, `\enum`, `\wmi`} {
		if strings.HasSuffix(rest, noise) || strings.Contains(rest, noise+`\`) {
			return RegistryClassification{
				Hive:                hive,
				NormalizedPath:      norm,
				SemanticCategory:    RegCategoryWindowsInternal,
				Behavior:            "service_internal_state_change",
				InitialSeverity:     "informational",
				RequiresCorrelation: false,
				EmitByDefault:       false,
				Reasons:             []string{"service_noise_subtree:" + strings.Trim(noise, `\`)},
			}
		}
	}

	// Firewall policy changes under SharedAccess are security policy changes.
	// Routine MPSsvc (svchost.exe) writes to FirewallRules / AppIso FirewallRules
	// are internal Windows state changes.
	if strings.Contains(rest, `\parameters\firewallpolicy\`) || strings.HasSuffix(rest, `\parameters\firewallpolicy`) {
		isRulesSubtree := strings.Contains(rest, `\firewallpolicy\firewallrules`) ||
			strings.Contains(rest, `\firewallpolicy\restrictedservices\appiso\firewallrules`)
		if isRulesSubtree && writerBase == "svchost.exe" {
			return RegistryClassification{
				Hive:                hive,
				NormalizedPath:      norm,
				SemanticCategory:    RegCategoryWindowsInternal,
				Behavior:            "firewall_rules_internal_sync",
				InitialSeverity:     "informational",
				RequiresCorrelation: false,
				RequiresInvestigate: false,
				EmitByDefault:       false,
				Reasons:             []string{"svchost_firewall_rules_maintenance"},
			}
		}
		return RegistryClassification{
			Hive:                 hive,
			NormalizedPath:       norm,
			SemanticCategory:     RegCategorySecurityPolicy,
			Behavior:             "firewall_policy_modification",
			InitialSeverity:      "high",
			RequiresCorrelation:  true,
			RequiresInvestigate:  true,
			EmitByDefault:        true,
			AgentDefaultSeverity: "high",
			Reasons:              []string{"firewall_policy_subtree"},
		}
	}

	// Classic service persistence / hijacking values.
	for _, value := range []string{`\imagepath`, `\servicedll`, `\start`, `\type`, `\failurecommand`, `\errorcontrol`, `\objectname`} {
		if strings.HasSuffix(rest, value) {
			return RegistryClassification{
				Hive:                 hive,
				NormalizedPath:       norm,
				SemanticCategory:     RegCategoryServicePersistence,
				Behavior:             "service_configuration_modification",
				InitialSeverity:      "medium",
				RequiresCorrelation:  true,
				RequiresInvestigate:  true,
				EmitByDefault:        true,
				AgentDefaultSeverity: "high",
				Reasons:              []string{"service_persistence_value:" + strings.Trim(value, `\`)},
			}
		}
	}

	// Direct creation of a new service key: Services\<ServiceName>.
	if strings.EqualFold(strings.TrimSpace(op), "create") && !strings.Contains(rest, `\`) {
		return RegistryClassification{
			Hive:                 hive,
			NormalizedPath:       norm,
			SemanticCategory:     RegCategoryServicePersistence,
			Behavior:             "service_creation",
			InitialSeverity:      "medium",
			RequiresCorrelation:  true,
			RequiresInvestigate:  true,
			EmitByDefault:        true,
			AgentDefaultSeverity: "high",
			Reasons:              []string{"new_service_key_created"},
		}
	}

	return RegistryClassification{
		Hive:                hive,
		NormalizedPath:      norm,
		SemanticCategory:    RegCategoryWindowsInternal,
		Behavior:            "service_subkey_modification",
		InitialSeverity:     "informational",
		RequiresCorrelation: true,
		EmitByDefault:       false,
		Reasons:             []string{"unclassified_service_subkey"},
	}
}

// VerifyRegistryAttribution checks whether the reported writer process has
// sufficient corroborating identity evidence to be considered verified.
func VerifyRegistryAttribution(in RegistryEventInput) RegistryAttribution {
	// Detect PID reuse explicitly.
	if !in.ExpectedCreateTime.IsZero() && !in.ProcessCreationTime.IsZero() {
		diff := in.ExpectedCreateTime.Sub(in.ProcessCreationTime)
		if diff < 0 {
			diff = -diff
		}
		if diff > 2*time.Second {
			return RegistryAttribution{
				AttributionVerified:   false,
				AttributionConfidence: 0,
				ProcessIdentity:       "unknown",
				PIDReused:             true,
				Reason:                "process_creation_time_mismatch_pid_reused",
				Signals:               []string{"pid_reuse_detected"},
			}
		}
	}
	if !in.EventTime.IsZero() && !in.ProcessCreationTime.IsZero() && in.ProcessCreationTime.After(in.EventTime.Add(2*time.Second)) {
		return RegistryAttribution{
			AttributionVerified:   false,
			AttributionConfidence: 0,
			ProcessIdentity:       "unknown",
			PIDReused:             true,
			Reason:                "process_created_after_registry_event_pid_reused",
			Signals:               []string{"pid_reuse_detected"},
		}
	}

	if in.ProcessDisappeared {
		return RegistryAttribution{
			AttributionVerified:   false,
			AttributionConfidence: 10,
			ProcessIdentity:       "unknown",
			ProcessDisappeared:    true,
			Reason:                "writer_process_exited_before_verification",
			Signals:               []string{"pid_disappeared"},
		}
	}

	var signals []string
	score := 0
	if in.WriterPID > 0 {
		score += 10
		signals = append(signals, "writer_pid_present")
	}
	if strings.TrimSpace(in.WriterImage) != "" {
		score += 25
		signals = append(signals, "writer_image_present")
	}
	if !in.ProcessCreationTime.IsZero() {
		score += 25
		signals = append(signals, "process_creation_time_present")
	}
	if strings.TrimSpace(in.WriterSHA256) != "" {
		score += 15
		signals = append(signals, "writer_sha256_present")
	}
	if strings.TrimSpace(in.WriterSID) != "" || strings.TrimSpace(in.WriterUser) != "" {
		score += 10
		signals = append(signals, "writer_identity_present")
	}
	if strings.TrimSpace(in.ParentImage) != "" || in.ParentPID > 0 {
		score += 10
		signals = append(signals, "parent_context_present")
	}
	if strings.TrimSpace(in.SessionID) != "" {
		score += 5
		signals = append(signals, "session_id_present")
	}
	if score > 100 {
		score = 100
	}

	// Process name alone (e.g. conhost.exe + PID) is never sufficient to verify
	// who actually performed a registry write.
	hasStrongIdentity := strings.TrimSpace(in.WriterImage) != "" &&
		(!in.ProcessCreationTime.IsZero() || strings.TrimSpace(in.WriterSHA256) != "" || strings.TrimSpace(in.WriterSID) != "")
	if hasStrongIdentity && score >= 50 {
		return RegistryAttribution{
			AttributionVerified:   true,
			AttributionConfidence: score,
			ProcessIdentity:       filepath.Base(strings.ReplaceAll(in.WriterImage, `\`, "/")),
			Reason:                "writer_corroborated_with_forensic_identity",
			Signals:               signals,
		}
	}

	if in.WriterPID <= 0 && strings.TrimSpace(in.WriterName) == "" && strings.TrimSpace(in.WriterImage) == "" {
		return RegistryAttribution{
			AttributionVerified:   false,
			AttributionConfidence: 0,
			ProcessIdentity:       "unknown",
			Reason:                "no_writer_process_information",
			Signals:               signals,
		}
	}

	return RegistryAttribution{
		AttributionVerified:   false,
		AttributionConfidence: score,
		ProcessIdentity:       "unknown",
		Reason:                "insufficient_corroboration_for_reported_writer",
		Signals:               signals,
	}
}

// AssessRegistryRisk computes separated detection_confidence, threat_risk_score,
// attribution_confidence, and correlation_confidence along with justified MITRE
// ATT&CK mappings and a proportional response policy.
func AssessRegistryRisk(
	in RegistryEventInput,
	cls RegistryClassification,
	attr RegistryAttribution,
	corr RegistryCorrelationContext,
) RegistryRiskAssessment {
	// High confidence that the event itself was observed; never conflate this
	// with threat risk.
	detectionConfidence := 90
	if in.TelemetrySource != "" {
		detectionConfidence = 95
	}

	correlationConfidence := 0
	if corr.CorrelatedEventCount > 0 || len(corr.CorrelatedSignals) > 0 {
		correlationConfidence = 50 + corr.CorrelatedEventCount*10
		if correlationConfidence > 95 {
			correlationConfidence = 95
		}
	}

	// Base contextual risk by semantic category.
	var risk int
	var factors []RegistryRiskFactor
	addFactor := func(name string, delta int, desc string) {
		risk += delta
		factors = append(factors, RegistryRiskFactor{Name: name, Delta: delta, Description: desc})
	}

	switch cls.SemanticCategory {
	case RegCategoryPrivacyCapability, RegCategoryPrivacyCapabilityCandidate:
		addFactor("semantic_privacy_capability", 5, "Cambio de permiso/capacidad de privacidad (clasificación provisional; requiere correlación)")
	case RegCategoryApplicationConfig:
		addFactor("semantic_application_config", 5, "Cambio de configuración de aplicación o registro AppX")
	case RegCategoryWindowsInternal:
		addFactor("semantic_windows_internal", 10, "Subclave interna del sistema operativo sin marcador de manipulación")
	case RegCategoryStartupPersistence:
		addFactor("semantic_startup_persistence", 35, "Modificación de clave de inicio (requiere contexto del escritor)")
	case RegCategoryServicePersistence:
		addFactor("semantic_service_persistence", 40, "Modificación de configuración o creación de servicio (requiere contexto del escritor)")
	case RegCategorySecurityPolicy:
		addFactor("semantic_security_policy", 45, "Modificación de política de seguridad o firewall")
	case RegCategoryDefenderTampering:
		addFactor("semantic_defender_tampering", 65, "Modificación en subclave de protección, exclusiones o política de Windows Defender")
	case RegCategorySecurityToolTampering:
		addFactor("semantic_security_tool_tampering", 60, "Modificación en ubicación sensible de hijacking o control de seguridad")
	default:
		addFactor("semantic_unknown_registry", 20, "Clave de registro no clasificada; no se asume legitimidad")
	}

	// Writer context (only trusted when corroborated / verified).
	writerBase := strings.ToLower(strings.TrimSpace(in.WriterName))
	if in.WriterImage != "" {
		writerBase = strings.ToLower(filepath.Base(strings.ReplaceAll(in.WriterImage, `\`, "/")))
	}
	isSuspiciousWriter := suspiciousWriterNames[writerBase] || corr.HasSuspiciousScript
	isUnsignedWriter := strings.EqualFold(in.WriterSignature, "unsigned") || strings.EqualFold(in.WriterSignature, "invalid") || corr.HasUnsignedWriter
	isSignedValid := strings.EqualFold(in.WriterSignature, "valid")

	if isSuspiciousWriter {
		addFactor("suspicious_script_or_lolbin_writer", 25, "Escritura realizada o correlacionada con intérprete/LOLBin ("+writerBase+")")
	}
	if isUnsignedWriter {
		addFactor("unsigned_or_invalid_writer", 20, "El ejecutable escritor no dispone de firma válida")
	}
	if attr.AttributionVerified && isSignedValid && !isSuspiciousWriter && !corr.HasMaliciousProcess && !corr.HasDefenderDisabled && !corr.HasExclusionAdded {
		if installerWriterNames[writerBase] || corr.HasKnownGoodInstaller {
			addFactor("verified_signed_installer", -20, "Escritor verificado y firmado como instalador legítimo")
		} else {
			addFactor("verified_signed_writer", -15, "Escritor verificado con firma digital válida y sin señales maliciosas")
		}
	}

	// Correlated endpoint behavior.
	if corr.HasExclusionAdded {
		addFactor("correlated_defender_exclusion", 20, "Creación de exclusiones de Windows Defender")
	}
	if corr.HasDefenderDisabled {
		addFactor("correlated_defender_disabled", 25, "Desactivación de protecciones de seguridad correlacionada")
	}
	if corr.HasPersistenceChain {
		addFactor("correlated_persistence_chain", 15, "Cadena de persistencia correlacionada en el endpoint")
	}
	if corr.HasMaliciousProcess {
		addFactor("correlated_malicious_process", 25, "Actividad de proceso malicioso correlacionada")
	}

	// activity_class=legitimate is ONLY recorded as a contextual note, NEVER an
	// automatic risk reduction without corroborating evidence.
	if strings.EqualFold(strings.TrimSpace(in.ActivityClass), "legitimate") {
		factors = append(factors, RegistryRiskFactor{
			Name:        "activity_class_legitimate_contextual_only",
			Delta:       0,
			Description: "activity_class=legitimate se conserva como señal contextual; no reduce el riesgo sin evidencia corroborante",
		})
	}

	if risk < 0 {
		risk = 0
	}
	if risk > 100 {
		risk = 100
	}

	// Determine whether threat_risk_score should be null (unknown attribution
	// on non-critical/non-corroborated events per specification).
	var threatRiskPtr *int
	hasStrongMaliciousSignal := corr.HasMaliciousProcess || corr.HasDefenderDisabled || corr.HasExclusionAdded ||
		isSuspiciousWriter || isUnsignedWriter ||
		cls.SemanticCategory == RegCategoryDefenderTampering ||
		cls.SemanticCategory == RegCategorySecurityToolTampering
	if attr.AttributionVerified || hasStrongMaliciousSignal {
		val := risk
		threatRiskPtr = &val
	}

	// Persistence & defense evasion flags require contextual support.
	persistence := false
	defenseEvasion := false
	var mitreEvidence []RegistryMitreEvidence
	telemetrySrc := in.TelemetrySource
	if telemetrySrc == "" {
		telemetrySrc = "agent_registry"
	}

	switch cls.SemanticCategory {
	case RegCategoryStartupPersistence:
		if hasStrongMaliciousSignal || (!attr.AttributionVerified && risk >= 35) {
			persistence = true
			ev := []string{"startup_key_modified:" + cls.NormalizedPath}
			if isSuspiciousWriter {
				ev = append(ev, "suspicious_writer:"+writerBase)
			}
			if isUnsignedWriter {
				ev = append(ev, "unsigned_writer")
			}
			mitreEvidence = append(mitreEvidence, RegistryMitreEvidence{
				TechniqueID:     "T1547.001",
				TechniqueName:   "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
				Tactic:          "persistence",
				Confidence:      risk,
				TelemetrySource: telemetrySrc,
				Evidence:        ev,
			})
		}
	case RegCategoryServicePersistence:
		if hasStrongMaliciousSignal || (!attr.AttributionVerified && risk >= 40) {
			persistence = true
			ev := []string{"service_registry_modified:" + cls.NormalizedPath}
			if isSuspiciousWriter {
				ev = append(ev, "suspicious_writer:"+writerBase)
			}
			mitreEvidence = append(mitreEvidence, RegistryMitreEvidence{
				TechniqueID:     "T1543.003",
				TechniqueName:   "Create or Modify System Process: Windows Service",
				Tactic:          "persistence",
				Confidence:      risk,
				TelemetrySource: telemetrySrc,
				Evidence:        ev,
			})
		}
	case RegCategoryDefenderTampering:
		defenseEvasion = true
		ev := []string{"defender_key_modified:" + cls.NormalizedPath}
		if corr.HasExclusionAdded {
			ev = append(ev, "defender_exclusion_added")
		}
		if corr.HasDefenderDisabled {
			ev = append(ev, "defender_protection_disabled")
		}
		mitreEvidence = append(mitreEvidence, RegistryMitreEvidence{
			TechniqueID:     "T1562.001",
			TechniqueName:   "Impair Defenses: Disable or Modify Tools",
			Tactic:          "defense-evasion",
			Confidence:      risk,
			TelemetrySource: telemetrySrc,
			Evidence:        ev,
		})
		if corr.HasMaliciousProcess || corr.HasDefenderDisabled || isSuspiciousWriter {
			mitreEvidence = append(mitreEvidence, RegistryMitreEvidence{
				TechniqueID:     "T1112",
				TechniqueName:   "Modify Registry",
				Tactic:          "defense-evasion",
				Confidence:      risk,
				TelemetrySource: telemetrySrc,
				Evidence:        append([]string{"registry_tampering_with_evasion_context"}, ev...),
			})
		}
	case RegCategorySecurityToolTampering:
		defenseEvasion = true
		mitreEvidence = append(mitreEvidence, RegistryMitreEvidence{
			TechniqueID:     "T1112",
			TechniqueName:   "Modify Registry",
			Tactic:          "defense-evasion",
			Confidence:      risk,
			TelemetrySource: telemetrySrc,
			Evidence:        []string{"security_control_registry_modified:" + cls.NormalizedPath},
		})
	}

	var mitreIDs []string
	for _, me := range mitreEvidence {
		mitreIDs = append(mitreIDs, me.TechniqueID+" - "+me.TechniqueName)
	}

	// Derive severity from contextual threat risk (never from detection confidence).
	severity := "informational"
	switch {
	case risk >= 85 && (corr.HasMaliciousProcess || corr.HasDefenderDisabled || corr.HasPersistenceChain || (cls.SemanticCategory == RegCategoryDefenderTampering && (isSuspiciousWriter || isUnsignedWriter))):
		severity = "critical"
	case risk >= 65:
		severity = "high"
	case risk >= 40:
		severity = "medium"
	case risk >= 20:
		severity = "low"
	default:
		severity = "informational"
	}

	// Proportional response policy.
	responsePolicy := RegResponseInform
	responseRationale := "Sin indicadores corroborantes de amenaza; conservar telemetría para correlación."
	switch severity {
	case "critical":
		responsePolicy = RegResponseContainReview
		responseRationale = "Riesgo crítico con evidencia correlacionada; revisar contención según atribución."
	case "high":
		responsePolicy = RegResponseAlert
		responseRationale = "Riesgo alto en clave sensible o escritor sospechoso; requiere alerta e investigación."
	case "medium":
		responsePolicy = RegResponseInvestigate
		responseRationale = "Modificación contextualmente relevante; requiere enriquecimiento y correlación."
	case "low":
		responsePolicy = RegResponseInvestigate
		responseRationale = "Actividad de bajo riesgo o clave no clasificada; conservar y solicitar correlación."
	}
	if !attr.AttributionVerified && responsePolicy == RegResponseContainReview {
		responsePolicy = RegResponseAlert
		responseRationale = "Riesgo crítico pero atribución no verificada; no aplicar contención automática sin verificar el escritor."
	}

	requiresInvestigation := cls.RequiresInvestigate || !attr.AttributionVerified || risk >= 20

	return RegistryRiskAssessment{
		DetectionConfidence:   detectionConfidence,
		ThreatRiskScore:       threatRiskPtr,
		AttributionConfidence: attr.AttributionConfidence,
		CorrelationConfidence: correlationConfidence,
		Severity:              severity,
		Persistence:           persistence,
		DefenseEvasion:        defenseEvasion,
		RequiresCorrelation:   cls.RequiresCorrelation || !attr.AttributionVerified,
		RequiresInvestigation: requiresInvestigation,
		ResponsePolicy:        responsePolicy,
		ResponseRationale:     responseRationale,
		MitreEvidence:         mitreEvidence,
		MitreTechniques:       mitreIDs,
		Factors:               factors,
	}
}
