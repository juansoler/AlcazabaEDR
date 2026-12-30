package aiadversary

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// KillChainPhase orders progressive attack stages.
type KillChainPhase string

const (
	PhaseRecon           KillChainPhase = "recon"
	PhaseVulnProbe       KillChainPhase = "vuln_probe"
	PhaseExploitAttempt  KillChainPhase = "exploit_attempt"
	PhaseExecution       KillChainPhase = "execution"
	PhaseCredAccess      KillChainPhase = "cred_access"
	PhasePersistence     KillChainPhase = "persistence"
	PhaseLateralMovement KillChainPhase = "lateral_movement"
)

var phaseRank = map[KillChainPhase]int{
	PhaseRecon:           1,
	PhaseVulnProbe:       2,
	PhaseExploitAttempt:  3,
	PhaseExecution:       4,
	PhaseCredAccess:      5,
	PhasePersistence:     6,
	PhaseLateralMovement: 7,
}

// Signal represents one observable reconnaissance, probing, or post-exploit signal.
type Signal struct {
	EventID      string         `json:"event_id"`
	TargetHostID string         `json:"target_host_id"`
	SourceIP     string         `json:"source_ip,omitempty"`
	Identity     string         `json:"identity,omitempty"`
	TargetPath   string         `json:"target_path,omitempty"` // port, URL, API path, service
	Technique    string         `json:"technique"`
	Phase        KillChainPhase `json:"phase"`
	StatusCode   int            `json:"status_code,omitempty"`
	Timestamp    time.Time      `json:"timestamp"`
}

// Finding represents an explainable, contextual AI-adversary/automated-attack assessment.
type Finding struct {
	ID              string         `json:"id"`
	TargetHostID    string         `json:"target_host_id"`
	CurrentPhase    KillChainPhase `json:"current_phase"`
	HighestRank     int            `json:"highest_rank"`
	RiskScore       float64        `json:"risk_score"` // 0..100
	Severity        string         `json:"severity"`
	DistinctSources int            `json:"distinct_sources"`
	DistinctTargets int            `json:"distinct_targets"`
	DistinctTechs   int            `json:"distinct_techniques"`
	AdaptivePivots  int            `json:"adaptive_pivots"`
	PhaseHistory    []string       `json:"phase_history"`
	EvidenceRefs    []string       `json:"evidence_refs"`
	Reasons         []string       `json:"reasons"`
	LastSeenAt      time.Time      `json:"last_seen_at"`
}

type hostWindow struct {
	signals      []Signal
	lastNegBySrc map[string]string
	adaptive     int
	phaseSet     map[KillChainPhase]bool
}

// Detector implements multi-window (default 1h) distributed & adaptive
// reconnaissance detection and Kill-Chain phase progression without attempting
// to fingerprint which AI model an attacker uses.
type Detector struct {
	mu         sync.RWMutex
	window     time.Duration
	authorized []netip.Prefix
	hosts      map[string]*hostWindow
	findings   map[string]Finding
}

// NewDetector creates an AI Adversary Behavior Detector.
func NewDetector(window time.Duration) *Detector {
	if window <= 0 {
		window = time.Hour
	}
	return &Detector{
		window:   window,
		hosts:    make(map[string]*hostWindow),
		findings: make(map[string]Finding),
	}
}

// AllowScannerCIDR registers an authorized scanner CIDR so expected pentests
// or vulnerability scanners do not trigger false positives.
func (d *Detector) AllowScannerCIDR(cidr string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.authorized = append(d.authorized, p)
	return nil
}

func (d *Detector) isAuthorizedLocked(ip string) bool {
	if ip == "" || len(d.authorized) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	for _, p := range d.authorized {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Observe ingests a Signal and returns a Finding when distributed, adaptive,
// or multi-phase automated adversary behavior is detected.
func (d *Detector) Observe(sig Signal) (*Finding, bool) {
	if sig.TargetHostID == "" {
		return nil, false
	}
	if sig.Timestamp.IsZero() {
		sig.Timestamp = time.Now().UTC()
	}
	if sig.Phase == "" {
		sig.Phase = PhaseRecon
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.isAuthorizedLocked(sig.SourceIP) {
		return nil, false
	}

	hw, ok := d.hosts[sig.TargetHostID]
	if !ok {
		hw = &hostWindow{
			lastNegBySrc: make(map[string]string),
			phaseSet:     make(map[KillChainPhase]bool),
		}
		d.hosts[sig.TargetHostID] = hw
	}

	cutoff := sig.Timestamp.Add(-d.window)
	pruned := hw.signals[:0]
	for _, s := range hw.signals {
		if !s.Timestamp.Before(cutoff) {
			pruned = append(pruned, s)
		}
	}
	hw.signals = append(pruned, sig)
	if len(hw.signals) > 1024 {
		hw.signals = hw.signals[len(hw.signals)-1024:]
	}
	hw.phaseSet[sig.Phase] = true

	// Track adaptive pivots: switching target/technique after 401/403/404/429.
	if sig.SourceIP != "" && (sig.StatusCode == 401 || sig.StatusCode == 403 || sig.StatusCode == 404 || sig.StatusCode == 429) {
		prev := hw.lastNegBySrc[sig.SourceIP]
		curKey := sig.TargetPath + "|" + sig.Technique
		if prev != "" && prev != curKey {
			hw.adaptive++
		}
		hw.lastNegBySrc[sig.SourceIP] = curKey
	}

	sources := make(map[string]bool)
	targets := make(map[string]bool)
	techs := make(map[string]bool)
	phases := make(map[KillChainPhase]bool)
	var refs []string
	maxPhase := PhaseRecon
	maxRank := 0

	for _, s := range hw.signals {
		if s.SourceIP != "" {
			sources[s.SourceIP] = true
		}
		if s.TargetPath != "" {
			targets[s.TargetPath] = true
		}
		if s.Technique != "" {
			techs[s.Technique] = true
		}
		phases[s.Phase] = true
		if r := phaseRank[s.Phase]; r > maxRank {
			maxRank = r
			maxPhase = s.Phase
		}
		if s.EventID != "" && len(refs) < 25 {
			refs = append(refs, s.EventID)
		}
	}

	var score float64
	var reasons []string
	if len(sources) >= 3 && len(targets) >= 3 {
		score += 32
		reasons = append(reasons, fmt.Sprintf("Reconocimiento distribuido: %d IPs distintas enumerando %d objetivos", len(sources), len(targets)))
	}
	if hw.adaptive >= 2 {
		score += 24
		reasons = append(reasons, fmt.Sprintf("Estrategia adaptativa tras respuestas negativas (%d cambios de vector)", hw.adaptive))
	}
	if len(techs) >= 3 {
		score += 18
		reasons = append(reasons, fmt.Sprintf("Diversidad de técnicas automatizadas (%d técnicas en ventana)", len(techs)))
	}
	if len(phases) >= 2 {
		score += 20 + float64(maxRank*5)
		reasons = append(reasons, fmt.Sprintf("Transición multi-fase en kill-chain (%d fases, máx: %s)", len(phases), maxPhase))
	}
	if score < 40 {
		return nil, false
	}
	if score > 100 {
		score = 100
	}
	sev := "medium"
	if score >= 80 {
		sev = "critical"
	} else if score >= 60 {
		sev = "high"
	}

	phaseList := make([]string, 0, len(phases))
	for p := range phases {
		phaseList = append(phaseList, string(p))
	}
	sort.Strings(phaseList)

	h := sha256.Sum256([]byte(sig.TargetHostID + "|" + string(maxPhase)))
	f := Finding{
		ID:              "adv_" + hex.EncodeToString(h[:8]),
		TargetHostID:    sig.TargetHostID,
		CurrentPhase:    maxPhase,
		HighestRank:     maxRank,
		RiskScore:       score,
		Severity:        sev,
		DistinctSources: len(sources),
		DistinctTargets: len(targets),
		DistinctTechs:   len(techs),
		AdaptivePivots:  hw.adaptive,
		PhaseHistory:    phaseList,
		EvidenceRefs:    refs,
		Reasons:         reasons,
		LastSeenAt:      sig.Timestamp,
	}
	d.findings[sig.TargetHostID] = f
	return &f, true
}

// ListFindings returns current adversary findings sorted by risk descending.
func (d *Detector) ListFindings() []Finding {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Finding, 0, len(d.findings))
	for _, f := range d.findings {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RiskScore > out[j].RiskScore
	})
	return out
}
