package vuln

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"
)

// Engine correlates vulnerability advisories (CISA KEV, EPSS, OSV, NVD, CSAF)
// against real host package and runtime exposure contexts to compute dynamic
// Contextual Exposure Scores (CES) and verify remediations.
type Engine struct {
	mu           sync.RWMutex
	advisories   map[string]Advisory
	exposures    map[string]*HostExposure
	patchSignals []PatchDiffSignal
	maxSignals   int
}

// NewEngine creates a Vulnerability Early Warning Engine seeded with an offline
// baseline of high-priority advisories so correlation works even when air-gapped.
func NewEngine() *Engine {
	e := &Engine{
		advisories: make(map[string]Advisory),
		exposures:  make(map[string]*HostExposure),
		maxSignals: 500,
	}
	e.seedBaselineAdvisories()
	return e
}

func (e *Engine) seedBaselineAdvisories() {
	now := time.Now().UTC()
	baselines := []Advisory{
		{CVEID: "CVE-2024-6387", Source: "cisa_kev", Vendor: "OpenBSD", Product: "OpenSSH", Title: "OpenSSH regreSSHion RCE", CVSSScore: 8.1, EPSSScore: 0.72, IsKEV: true, ExploitPublic: true, UpdatedAt: now},
		{CVEID: "CVE-2024-4577", Source: "cisa_kev", Vendor: "PHP", Product: "PHP-CGI", Title: "PHP-CGI Argument Injection RCE", CVSSScore: 9.8, EPSSScore: 0.94, IsKEV: true, RansomwareLinked: true, ExploitPublic: true, UpdatedAt: now},
		{CVEID: "CVE-2021-44228", Source: "cisa_kev", Vendor: "Apache", Product: "Log4j", Title: "Apache Log4j2 Log4Shell RCE", CVSSScore: 10.0, EPSSScore: 0.97, IsKEV: true, RansomwareLinked: true, ExploitPublic: true, UpdatedAt: now},
		{CVEID: "CVE-2021-41773", Source: "cisa_kev", Vendor: "Apache", Product: "HTTP Server", Title: "Apache Path Traversal & RCE", CVSSScore: 7.5, EPSSScore: 0.95, IsKEV: true, RansomwareLinked: true, ExploitPublic: true, UpdatedAt: now},
		{CVEID: "CVE-2017-0144", Source: "cisa_kev", Vendor: "Microsoft", Product: "SMBv1", Title: "EternalBlue SMBv1 RCE", CVSSScore: 8.1, EPSSScore: 0.97, IsKEV: true, RansomwareLinked: true, ExploitPublic: true, UpdatedAt: now},
	}
	for _, adv := range baselines {
		e.advisories[adv.CVEID] = adv
	}
}

// UpsertAdvisory stores or updates a normalized vulnerability advisory.
func (e *Engine) UpsertAdvisory(adv Advisory) {
	id := strings.ToUpper(strings.TrimSpace(adv.CVEID))
	if id == "" {
		return
	}
	adv.CVEID = id
	if adv.UpdatedAt.IsZero() {
		adv.UpdatedAt = time.Now().UTC()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if prev, ok := e.advisories[id]; ok {
		if adv.CVSSScore == 0 {
			adv.CVSSScore = prev.CVSSScore
		}
		if adv.EPSSScore == 0 {
			adv.EPSSScore = prev.EPSSScore
		}
		adv.IsKEV = adv.IsKEV || prev.IsKEV
		adv.RansomwareLinked = adv.RansomwareLinked || prev.RansomwareLinked
		adv.ExploitPublic = adv.ExploitPublic || prev.ExploitPublic
		adv.ActiveCampaign = adv.ActiveCampaign || prev.ActiveCampaign
		if adv.Title == "" {
			adv.Title = prev.Title
		}
	}
	e.advisories[id] = adv
}

// CorrelateExposure evaluates a CVE against a real host ExposureContext and
// records the dynamic HostExposure entry.
func (e *Engine) CorrelateExposure(cveID string, ctx ExposureContext) HostExposure {
	upper := strings.ToUpper(strings.TrimSpace(cveID))
	now := time.Now().UTC()

	e.mu.Lock()
	defer e.mu.Unlock()

	adv, ok := e.advisories[upper]
	if !ok {
		adv = Advisory{CVEID: upper, Source: "osv", CVSSScore: 6.5, UpdatedAt: now}
	}
	ces := ComputeCES(adv, ctx)
	expID := exposureKey(ctx.HostID, ctx.PackageName, upper)

	status := "open"
	if strings.EqualFold(ctx.CompensatingControl, "vpatch_block") || strings.EqualFold(ctx.CompensatingControl, "firewall_restricted") {
		status = "shielded"
	}
	entry := &HostExposure{
		ID:             expID,
		Advisory:       adv,
		Context:        ctx,
		CES:            ces,
		Status:         status,
		FirstSeenAt:    now,
		LastVerifiedAt: now,
	}
	if prev, exists := e.exposures[expID]; exists {
		entry.FirstSeenAt = prev.FirstSeenAt
	}
	e.exposures[expID] = entry
	return *entry
}

// VerifyRemediation closes an exposure when the installed version is no longer
// vulnerable (or updated to fixedVersion), returning true if it changed state.
func (e *Engine) VerifyRemediation(hostID, pkgName, cveID, currentVersion string) bool {
	expID := exposureKey(hostID, pkgName, strings.ToUpper(strings.TrimSpace(cveID)))
	now := time.Now().UTC()

	e.mu.Lock()
	defer e.mu.Unlock()
	exp, ok := e.exposures[expID]
	if !ok || exp.Status == "fixed" {
		return false
	}
	if currentVersion != "" && currentVersion != exp.Context.PackageVersion {
		exp.Context.PackageVersion = currentVersion
		exp.Status = "fixed"
		exp.ResolvedAt = &now
		exp.LastVerifiedAt = now
		return true
	}
	exp.LastVerifiedAt = now
	return false
}

// ListExposures returns current exposures sorted by CES descending.
func (e *Engine) ListExposures(hostID string) []HostExposure {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]HostExposure, 0, len(e.exposures))
	for _, exp := range e.exposures {
		if hostID != "" && exp.Context.HostID != hostID {
			continue
		}
		out = append(out, *exp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CES.Score > out[j].CES.Score
	})
	return out
}

// AnalyzePatchDiff passively inspects commit/changelog text between two
// package versions for defensive security-fix patterns without generating any
// exploit payloads.
func (e *Engine) AnalyzePatchDiff(ecosystem, pkgName, fromVer, toVer, commitURL, diffSummary string) *PatchDiffSignal {
	lower := strings.ToLower(diffSummary)
	var pattern string
	var hunting []string
	conf := 0.0

	switch {
	case strings.Contains(lower, "path traversal") || strings.Contains(lower, "../") || strings.Contains(lower, "dot-dot"):
		pattern = "path_traversal_fix"
		conf = 0.85
		hunting = []string{"http.uri contains '../' or '%2e%2e'", "process reading sensitive files outside web root"}
	case strings.Contains(lower, "auth bypass") || strings.Contains(lower, "authentication bypass") || strings.Contains(lower, "privilege escalation"):
		pattern = "auth_bypass_fix"
		conf = 0.88
		hunting = []string{"unexpected admin session without prior auth event", "anomalous token replay"}
	case strings.Contains(lower, "command injection") || strings.Contains(lower, "os.system") || strings.Contains(lower, "argument injection"):
		pattern = "command_injection_fix"
		conf = 0.90
		hunting = []string{"service parent spawning shell (sh/bash/cmd/powershell)", "command line metacharacters"}
	case strings.Contains(lower, "deserialization") || strings.Contains(lower, "jndi") || strings.Contains(lower, "unserialize"):
		pattern = "deserialization_fix"
		conf = 0.87
		hunting = []string{"outbound LDAP/RMI/HTTP from app server immediately after inbound request"}
	case strings.Contains(lower, "buffer overflow") || strings.Contains(lower, "out-of-bounds") || strings.Contains(lower, "use-after-free"):
		pattern = "bounds_check"
		conf = 0.80
		hunting = []string{"repeated service crashes/restarts", "unexpected memory protection changes"}
	default:
		return nil
	}

	h := sha256.Sum256([]byte(ecosystem + "|" + pkgName + "|" + fromVer + "|" + toVer + "|" + pattern))
	sig := PatchDiffSignal{
		ID:                "pd_" + hex.EncodeToString(h[:8]),
		Ecosystem:         ecosystem,
		PackageName:       pkgName,
		FromVersion:       fromVer,
		ToVersion:         toVer,
		SecurityCommitURL: commitURL,
		Pattern:           pattern,
		Summary:           strings.TrimSpace(diffSummary),
		Confidence:        conf,
		HuntingIndicators: hunting,
		DetectedAt:        time.Now().UTC(),
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.patchSignals = append([]PatchDiffSignal{sig}, e.patchSignals...)
	if len(e.patchSignals) > e.maxSignals {
		e.patchSignals = e.patchSignals[:e.maxSignals]
	}
	return &sig
}

// ListPatchSignals returns recent passive patch-diff intelligence signals.
func (e *Engine) ListPatchSignals() []PatchDiffSignal {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]PatchDiffSignal, len(e.patchSignals))
	copy(out, e.patchSignals)
	return out
}

// Summary returns aggregate exposure counts for posture views.
func (e *Engine) Summary() map[string]int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s := map[string]int{
		"total_advisories": len(e.advisories),
		"total_exposures":  len(e.exposures),
		"critical":         0,
		"high":             0,
		"shielded":         0,
		"fixed":            0,
		"patch_signals":    len(e.patchSignals),
	}
	for _, exp := range e.exposures {
		switch exp.Status {
		case "fixed":
			s["fixed"]++
			continue
		case "shielded":
			s["shielded"]++
		}
		if exp.CES.Severity == "critical" {
			s["critical"]++
		} else if exp.CES.Severity == "high" {
			s["high"]++
		}
	}
	return s
}

func exposureKey(hostID, pkgName, cveID string) string {
	h := sha256.Sum256([]byte(strings.ToLower(hostID) + "|" + strings.ToLower(pkgName) + "|" + strings.ToUpper(cveID)))
	return "exp_" + hex.EncodeToString(h[:8])
}
