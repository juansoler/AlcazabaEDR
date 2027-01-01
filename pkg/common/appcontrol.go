package common

import (
	"encoding/json"
	"strings"
	"time"
)

// Application control enforcement modes.
const (
	AppControlModeOff             = "off"
	AppControlModeAudit           = "audit"
	AppControlModeBlockUntrusted  = "block_untrusted"
	AppControlModeStrictAllowlist = "strict_allowlist"

	AppControlPrefix = "APPCTL_JSON:"
)

// IsValidAppControlMode reports whether mode is a recognized policy mode.
func IsValidAppControlMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case AppControlModeOff, AppControlModeAudit, AppControlModeBlockUntrusted, AppControlModeStrictAllowlist:
		return true
	default:
		return false
	}
}

// AppControlPolicy governs whether users may install software or execute
// unauthorized/portable applications on endpoints.
type AppControlPolicy struct {
	Mode                         string   `json:"mode"` // off | audit | block_untrusted | strict_allowlist
	BlockInstallers              bool     `json:"block_installers"`
	BlockPortableUserPaths       bool     `json:"block_portable_user_paths"`
	BlockRemovableDrives         bool     `json:"block_removable_drives"`
	BlockUnauthorizedScripts     bool     `json:"block_unauthorized_scripts"`
	BlockContainerWorkloads      bool     `json:"block_container_workloads"`
	AllowSignedTrustedPublishers bool     `json:"allow_signed_trusted_publishers"`
	AutoQuarantineBlocked        bool     `json:"auto_quarantine_blocked"`
	NotifyUser                   bool     `json:"notify_user"`
	TrustedPublishers            []string `json:"trusted_publishers"`
	AllowedPaths                 []string `json:"allowed_paths"`
	AllowedHashes                []string `json:"allowed_hashes"`
	AllowedNames                 []string `json:"allowed_names"`
	BlockedHashes                []string `json:"blocked_hashes"`
	BlockedNames                 []string `json:"blocked_names"`
	Version                      int64    `json:"version"`
	UpdatedAt                    int64    `json:"updated_at"`
}

// DefaultAppControlPolicy returns safe production defaults (mode starts as "off"
// until an administrator activates audit or blocking from the console).
func DefaultAppControlPolicy() AppControlPolicy {
	return AppControlPolicy{
		Mode:                         AppControlModeOff,
		BlockInstallers:              true,
		BlockPortableUserPaths:       true,
		BlockRemovableDrives:         true,
		BlockUnauthorizedScripts:     false,
		BlockContainerWorkloads:      false,
		AllowSignedTrustedPublishers: true,
		AutoQuarantineBlocked:        false,
		NotifyUser:                   true,
		TrustedPublishers: []string{
			"Microsoft Corporation",
			"Microsoft Windows",
			"Google LLC",
			"Mozilla Corporation",
			"Apple Inc.",
			"Sentinel",
			"AlcazabaEDR",
		},
		AllowedPaths:  []string{},
		AllowedHashes: []string{},
		AllowedNames:  []string{},
		BlockedHashes: []string{},
		BlockedNames:  []string{},
		Version:       1,
		UpdatedAt:     time.Now().Unix(),
	}
}

// AppControlSyncPayload pushes the effective policy from server to endpoint.
type AppControlSyncPayload struct {
	Policy    AppControlPolicy `json:"policy"`
	HostID    string           `json:"host_id,omitempty"`
	UpdatedAt int64            `json:"updated_at"`
}

// AppControlEventPayload reports an audited or blocked software install/execution.
type AppControlEventPayload struct {
	EventID     string `json:"event_id"`
	HostID      string `json:"host_id"`
	Action      string `json:"action"`   // blocked | audited | quarantined
	Category    string `json:"category"` // portable | installer | removable_drive | denylist | untrusted_strict
	Reason      string `json:"reason"`
	PID         uint32 `json:"pid,omitempty"`
	ProcessName string `json:"process_name"`
	FilePath    string `json:"file_path,omitempty"`
	CommandLine string `json:"command_line,omitempty"`
	ParentName  string `json:"parent_name,omitempty"`
	User        string `json:"user,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	SignedValid bool   `json:"signed_valid,omitempty"`
	Signer      string `json:"signer,omitempty"`
	PolicyMode  string `json:"policy_mode"`
	Timestamp   int64  `json:"timestamp"`
}

// EncodeAppControlEvent serializes an AppControlEventPayload with AppControlPrefix.
func EncodeAppControlEvent(ev AppControlEventPayload) (string, error) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}
	return AppControlPrefix + string(raw), nil
}

// DecodeAppControlEvent parses an AppControlEventPayload carried inside a HashEvent.
func DecodeAppControlEvent(raw string) (AppControlEventPayload, bool) {
	if !strings.HasPrefix(raw, AppControlPrefix) {
		return AppControlEventPayload{}, false
	}
	var ev AppControlEventPayload
	if err := json.Unmarshal([]byte(strings.TrimPrefix(raw, AppControlPrefix)), &ev); err != nil {
		return AppControlEventPayload{}, false
	}
	return ev, true
}
