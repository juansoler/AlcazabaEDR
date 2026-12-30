package vuln

import "time"

// Advisory holds normalized vulnerability intelligence from NVD, CISA KEV,
// FIRST EPSS, OSV, MSRC, or vendor CSAF feeds.
type Advisory struct {
	CVEID            string    `json:"cve_id"`
	Source           string    `json:"source"`
	Vendor           string    `json:"vendor,omitempty"`
	Product          string    `json:"product,omitempty"`
	Title            string    `json:"title,omitempty"`
	Description      string    `json:"description,omitempty"`
	CVSSScore        float64   `json:"cvss_score"`
	EPSSScore        float64   `json:"epss_score"`
	EPSSPercentile   float64   `json:"epss_percentile"`
	IsKEV            bool      `json:"is_kev"`
	RansomwareLinked bool      `json:"ransomware_linked"`
	ExploitPublic    bool      `json:"exploit_public"`
	ActiveCampaign   bool      `json:"active_campaign"`
	PublishedAt      time.Time `json:"published_at,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// ExposureContext describes the real runtime exposure of a package/service on a host.
type ExposureContext struct {
	HostID              string   `json:"host_id"`
	Hostname            string   `json:"hostname,omitempty"`
	OS                  string   `json:"os,omitempty"`
	PackageName         string   `json:"package_name"`
	PackageVersion      string   `json:"package_version"`
	FixedVersion        string   `json:"fixed_version,omitempty"`
	Ecosystem           string   `json:"ecosystem,omitempty"`
	IsRunning           bool     `json:"is_running"`
	IsInternetExposed   bool     `json:"is_internet_exposed"`
	ExposedPort         int      `json:"exposed_port,omitempty"`
	PrivilegeLevel      string   `json:"privilege_level,omitempty"` // low | user | admin | system | root
	HasSecrets          bool     `json:"has_secrets"`
	AssetCriticality    float64  `json:"asset_criticality"` // 0.0..1.0
	LateralPathOpen     bool     `json:"lateral_path_open"`
	CompensatingControl string   `json:"compensating_control,omitempty"` // none | detect_only | vpatch_block | firewall_restricted
	MitigationEase      float64  `json:"mitigation_ease"`                // 0.0..1.0 (higher = easier to fix/mitigate)
	EvidenceRefs        []string `json:"evidence_refs,omitempty"`
}

// CESBreakdown explains each weighted contribution to the Contextual Exposure Score.
type CESBreakdown struct {
	Score               float64            `json:"score"`    // 0..100
	Severity            string             `json:"severity"` // low | medium | high | critical
	BaseIntelScore      float64            `json:"base_intel_score"`
	ExposureMultiplier  float64            `json:"exposure_multiplier"`
	ControlReduction    float64            `json:"control_reduction"`
	Factors             map[string]float64 `json:"factors"`
	Rationale           []string           `json:"rationale"`
	RecommendedAction   string             `json:"recommended_action"`
	RequiresHumanReview bool               `json:"requires_human_review"`
}

// HostExposure combines an Advisory with its real host ExposureContext and computed CES.
type HostExposure struct {
	ID             string          `json:"id"`
	Advisory       Advisory        `json:"advisory"`
	Context        ExposureContext `json:"context"`
	CES            CESBreakdown    `json:"ces"`
	Status         string          `json:"status"` // open | mitigated | shielded | fixed | accepted_risk
	FirstSeenAt    time.Time       `json:"first_seen_at"`
	LastVerifiedAt time.Time       `json:"last_verified_at"`
	ResolvedAt     *time.Time      `json:"resolved_at,omitempty"`
}

// PatchDiffSignal captures a passive security-relevant change detected between
// two upstream versions or commits without generating any exploit payload.
type PatchDiffSignal struct {
	ID                string    `json:"id"`
	Ecosystem         string    `json:"ecosystem"`
	PackageName       string    `json:"package_name"`
	FromVersion       string    `json:"from_version"`
	ToVersion         string    `json:"to_version"`
	SecurityCommitURL string    `json:"security_commit_url,omitempty"`
	Pattern           string    `json:"pattern"` // bounds_check | auth_bypass_fix | deserialization_fix | path_traversal_fix | command_injection_fix
	Summary           string    `json:"summary"`
	Confidence        float64   `json:"confidence"`
	HuntingIndicators []string  `json:"hunting_indicators,omitempty"`
	DetectedAt        time.Time `json:"detected_at"`
}
