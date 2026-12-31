package wazuh

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultCorrelationWindow = 15 * time.Minute
	maxSignalsPerHost        = 256
	maxTrackedHosts          = 512
	maxStoredIncidents       = 500
)

// Signal is a platform-neutral security evidence item fed into the cross-platform correlator.
type Signal struct {
	ID              string    `json:"id"`
	Platform        string    `json:"platform"` // "alcazaba" | "wazuh"
	HostID          string    `json:"host_id"`
	WazuhAgentID    string    `json:"wazuh_agent_id,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
	RuleID          string    `json:"rule_id"`
	Title           string    `json:"title"`
	Severity        string    `json:"severity"`
	Score           float64   `json:"score"`
	Category        string    `json:"category"` // fim, authentication, vulnerability, process, network, persistence, ueba, ioc, siem
	DetectionMethod string    `json:"detection_method,omitempty"`
	ProcessName     string    `json:"process_name,omitempty"`
	PID             int       `json:"pid,omitempty"`
	CommandLine     string    `json:"command_line,omitempty"`
	FilePath        string    `json:"file_path,omitempty"`
	SHA256          string    `json:"sha256,omitempty"`
	SrcIP           string    `json:"src_ip,omitempty"`
	DstIP           string    `json:"dst_ip,omitempty"`
	Domain          string    `json:"domain,omitempty"`
	User            string    `json:"user,omitempty"`
	CVE             string    `json:"cve,omitempty"`
	MitreTechniques []string  `json:"mitre_techniques,omitempty"`
	Summary         string    `json:"summary,omitempty"`
}

// CorrelatedIncident groups verified independent evidence from AlcazabaEDR and Wazuh.
type CorrelatedIncident struct {
	IncidentID      string    `json:"incident_id"`
	CorrelationID   string    `json:"correlation_id"`
	CorrelationRule string    `json:"correlation_rule"`
	HostID          string    `json:"host_id"`
	WazuhAgentID    string    `json:"wazuh_agent_id,omitempty"`
	Title           string    `json:"title"`
	Severity        string    `json:"severity"`
	Status          string    `json:"status"`
	Explanation     string    `json:"explanation"`
	Platforms       []string  `json:"platforms"`
	SharedEntities  []string  `json:"shared_entities,omitempty"`
	MitreTechniques []string  `json:"mitre_techniques,omitempty"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	Timeline        []Signal  `json:"timeline"`
}

// CrossPlatformCorrelator correlates independent evidences from AlcazabaEDR and Wazuh
// without artificially inflating severity merely because two sources exist.
type CrossPlatformCorrelator struct {
	mu            sync.RWMutex
	window        time.Duration
	signalsByHost map[string][]Signal
	lastSeenHost  map[string]time.Time
	incidents     map[string]*CorrelatedIncident
	onIncident    func(CorrelatedIncident)
}

func NewCrossPlatformCorrelator(window time.Duration, onIncident func(CorrelatedIncident)) *CrossPlatformCorrelator {
	if window <= 0 {
		window = defaultCorrelationWindow
	}
	return &CrossPlatformCorrelator{
		window:        window,
		signalsByHost: make(map[string][]Signal),
		lastSeenHost:  make(map[string]time.Time),
		incidents:     make(map[string]*CorrelatedIncident),
		onIncident:    onIncident,
	}
}

func (c *CrossPlatformCorrelator) SetCallback(fn func(CorrelatedIncident)) {
	c.mu.Lock()
	c.onIncident = fn
	c.mu.Unlock()
}

// Ingest records a signal and evaluates all 7 cross-platform correlation rules.
func (c *CrossPlatformCorrelator) Ingest(sig Signal) []CorrelatedIncident {
	if sig.HostID == "" || sig.Platform == "" {
		return nil
	}
	sig.Platform = strings.ToLower(strings.TrimSpace(sig.Platform))
	sig.Category = strings.ToLower(strings.TrimSpace(sig.Category))
	sig.Severity = strings.ToLower(strings.TrimSpace(sig.Severity))
	if sig.Timestamp.IsZero() {
		sig.Timestamp = time.Now().UTC()
	}

	c.mu.Lock()
	hostKey := strings.ToLower(strings.TrimSpace(sig.HostID))
	cutoff := sig.Timestamp.Add(-c.window)

	// Bound tracked hosts.
	if len(c.signalsByHost) >= maxTrackedHosts {
		for k, ts := range c.lastSeenHost {
			if ts.Before(cutoff) {
				delete(c.signalsByHost, k)
				delete(c.lastSeenHost, k)
			}
		}
	}

	// Prune old signals on this host.
	prev := c.signalsByHost[hostKey]
	kept := make([]Signal, 0, len(prev)+1)
	for _, item := range prev {
		if !item.Timestamp.Before(cutoff) && item.ID != sig.ID {
			kept = append(kept, item)
		}
	}

	var matched []CorrelatedIncident
	for _, peer := range kept {
		if peer.Platform == sig.Platform {
			continue
		}
		a, b := sig, peer // a is new signal, b is earlier peer from other platform
		for _, ruleFn := range correlationRules {
			if inc, ok := ruleFn(a, b, kept); ok {
				stored := c.upsertIncidentLocked(inc)
				matched = append(matched, stored)
			}
		}
	}

	kept = append(kept, sig)
	if len(kept) > maxSignalsPerHost {
		kept = kept[len(kept)-maxSignalsPerHost:]
	}
	c.signalsByHost[hostKey] = kept
	c.lastSeenHost[hostKey] = sig.Timestamp
	cb := c.onIncident
	c.mu.Unlock()

	if cb != nil {
		for _, inc := range matched {
			cb(inc)
		}
	}
	return matched
}

type ruleMatcher func(newSig, peer Signal, hostHistory []Signal) (CorrelatedIncident, bool)

var correlationRules = []ruleMatcher{
	matchFIMAndExecution,
	matchAuthFailureAndDiscovery,
	matchScriptAndPersistence,
	matchCVEAndExploitation,
	matchIOCAndNetworkOrHash,
	matchAlertAndUEBA,
	matchCrossPlatformKillChain,
}

func orderPair(a, b Signal) (wazuhSig, alcazabaSig Signal, ok bool) {
	if a.Platform == "wazuh" && b.Platform == "alcazaba" {
		return a, b, true
	}
	if a.Platform == "alcazaba" && b.Platform == "wazuh" {
		return b, a, true
	}
	return Signal{}, Signal{}, false
}

// 1. Wazuh FIM/Syscheck change + Alcazaba process execution on same file or hash.
func matchFIMAndExecution(a, b Signal, _ []Signal) (CorrelatedIncident, bool) {
	w, edr, ok := orderPair(a, b)
	if !ok {
		return CorrelatedIncident{}, false
	}
	if w.Category != "fim" && !strings.Contains(strings.ToLower(w.Title), "integrity") {
		return CorrelatedIncident{}, false
	}
	if edr.Category != "process" && edr.ProcessName == "" && edr.FilePath == "" {
		return CorrelatedIncident{}, false
	}
	var shared []string
	if w.SHA256 != "" && edr.SHA256 != "" && strings.EqualFold(w.SHA256, edr.SHA256) {
		shared = append(shared, "sha256:"+w.SHA256)
	}
	if sameFilePath(w.FilePath, edr.FilePath) {
		shared = append(shared, "file:"+w.FilePath)
	} else if w.FilePath != "" && edr.ProcessName != "" && strings.EqualFold(baseName(w.FilePath), baseName(edr.ProcessName)) {
		shared = append(shared, "binary:"+baseName(w.FilePath))
	}
	if len(shared) == 0 {
		return CorrelatedIncident{}, false
	}
	return buildIncident("corr-wazuh-fim-alcazaba-exec",
		"Wazuh FIM change followed by process execution in AlcazabaEDR",
		fmt.Sprintf("Wazuh reported a file integrity change (%s) and AlcazabaEDR observed matching execution (%s) linked by %s.", w.Title, edr.Title, strings.Join(shared, ", ")),
		w, edr, shared, false), true
}

// 2. Wazuh authentication failures + Alcazaba discovery/credential tool execution.
func matchAuthFailureAndDiscovery(a, b Signal, _ []Signal) (CorrelatedIncident, bool) {
	w, edr, ok := orderPair(a, b)
	if !ok {
		return CorrelatedIncident{}, false
	}
	if w.Category != "authentication" {
		return CorrelatedIncident{}, false
	}
	low := strings.ToLower(edr.Title + " " + edr.RuleID + " " + edr.ProcessName + " " + edr.CommandLine)
	isDiscovery := strings.Contains(low, "whoami") || strings.Contains(low, "nltest") ||
		strings.Contains(low, "net user") || strings.Contains(low, "discovery") ||
		strings.Contains(low, "recon") || strings.Contains(low, "systeminfo") ||
		strings.Contains(low, "mimikatz") || strings.Contains(low, "lsass") ||
		hasMitrePrefix(edr.MitreTechniques, "T1087", "T1082", "T1016", "T1003", "T1033")
	if !isDiscovery {
		return CorrelatedIncident{}, false
	}
	shared := []string{"host:" + w.HostID}
	if w.User != "" && edr.User != "" && strings.EqualFold(w.User, edr.User) {
		shared = append(shared, "user:"+w.User)
	}
	return buildIncident("corr-wazuh-auth-alcazaba-discovery",
		"Wazuh authentication failures correlated with discovery activity",
		fmt.Sprintf("Wazuh recorded authentication events (%s) and AlcazabaEDR observed discovery/credential activity (%s) on host %s.", w.Title, edr.Title, w.HostID),
		w, edr, shared, false), true
}

// 3. Alcazaba suspicious script/PowerShell + Wazuh persistence change.
func matchScriptAndPersistence(a, b Signal, _ []Signal) (CorrelatedIncident, bool) {
	w, edr, ok := orderPair(a, b)
	if !ok {
		return CorrelatedIncident{}, false
	}
	wLow := strings.ToLower(w.Category + " " + w.Title + " " + w.FilePath)
	isPersistence := w.Category == "persistence" ||
		strings.Contains(wLow, "persistence") || strings.Contains(wLow, "service") ||
		strings.Contains(wLow, "cron") || strings.Contains(wLow, "scheduled task") ||
		strings.Contains(wLow, "authorized_keys") || strings.Contains(wLow, "run\\") ||
		hasMitrePrefix(w.MitreTechniques, "T1053", "T1543", "T1547", "T1098")
	if !isPersistence {
		return CorrelatedIncident{}, false
	}
	eLow := strings.ToLower(edr.ProcessName + " " + edr.CommandLine + " " + edr.Title)
	isScript := strings.Contains(eLow, "powershell") || strings.Contains(eLow, "pwsh") ||
		strings.Contains(eLow, "cmd.exe") || strings.Contains(eLow, "wscript") ||
		strings.Contains(eLow, "cscript") || strings.Contains(eLow, "mshta") ||
		strings.Contains(eLow, "bash") || strings.Contains(eLow, "sh ") ||
		hasMitrePrefix(edr.MitreTechniques, "T1059")
	if !isScript {
		return CorrelatedIncident{}, false
	}
	shared := []string{"host:" + w.HostID}
	if edr.ProcessName != "" {
		shared = append(shared, "process:"+edr.ProcessName)
	}
	return buildIncident("corr-alcazaba-script-wazuh-persistence",
		"Suspicious script execution correlated with Wazuh persistence alert",
		fmt.Sprintf("AlcazabaEDR detected script execution (%s) and Wazuh flagged a persistence modification (%s) on host %s.", edr.Title, w.Title, w.HostID),
		w, edr, shared, true), true
}

// 4. Wazuh critical/high CVE + Alcazaba possible exploitation / runtime guard / anomalous process.
func matchCVEAndExploitation(a, b Signal, _ []Signal) (CorrelatedIncident, bool) {
	w, edr, ok := orderPair(a, b)
	if !ok {
		return CorrelatedIncident{}, false
	}
	if w.Category != "vulnerability" && w.CVE == "" {
		return CorrelatedIncident{}, false
	}
	if severityRank(w.Severity) < severityRank("high") {
		return CorrelatedIncident{}, false
	}
	isExploitLike := edr.Category == "virtual_patch" ||
		strings.HasPrefix(strings.ToLower(edr.RuleID), "vpatch/") ||
		strings.HasPrefix(strings.ToLower(edr.RuleID), "seq-") ||
		severityRank(edr.Severity) >= severityRank("high") ||
		hasMitrePrefix(edr.MitreTechniques, "T1190", "T1203", "T1505")
	if !isExploitLike {
		return CorrelatedIncident{}, false
	}
	shared := []string{"host:" + w.HostID}
	if w.CVE != "" {
		shared = append(shared, "cve:"+w.CVE)
	}
	return buildIncident("corr-wazuh-cve-alcazaba-exploit",
		fmt.Sprintf("Wazuh vulnerability (%s) correlated with suspicious runtime activity", firstStr(w.CVE, "CVE")),
		fmt.Sprintf("Wazuh reported a %s vulnerability (%s) while AlcazabaEDR detected potentially related activity (%s) on host %s.", w.Severity, firstStr(w.CVE, w.Title), edr.Title, w.HostID),
		w, edr, shared, false), true
}

// 5. IOC / IP / domain / SHA-256 match across platforms.
func matchIOCAndNetworkOrHash(a, b Signal, _ []Signal) (CorrelatedIncident, bool) {
	w, edr, ok := orderPair(a, b)
	if !ok {
		return CorrelatedIncident{}, false
	}
	var shared []string
	if w.SHA256 != "" && edr.SHA256 != "" && strings.EqualFold(w.SHA256, edr.SHA256) {
		shared = append(shared, "sha256:"+w.SHA256)
	}
	for _, wip := range nonEmptySlice(w.DstIP, w.SrcIP) {
		if wip == edr.DstIP || wip == edr.SrcIP {
			shared = append(shared, "ip:"+wip)
			break
		}
	}
	if w.Domain != "" && edr.Domain != "" && strings.EqualFold(w.Domain, edr.Domain) {
		shared = append(shared, "domain:"+strings.ToLower(w.Domain))
	}
	if len(shared) == 0 {
		return CorrelatedIncident{}, false
	}
	return buildIncident("corr-ioc-network-match",
		"Shared IOC / indicator matched across Wazuh and AlcazabaEDR",
		fmt.Sprintf("Wazuh (%s) and AlcazabaEDR (%s) independently observed the same indicator(s): %s.", w.Title, edr.Title, strings.Join(shared, ", ")),
		w, edr, shared, false), true
}

// 6. Wazuh security alert + Alcazaba UEBA behavioral anomaly.
func matchAlertAndUEBA(a, b Signal, _ []Signal) (CorrelatedIncident, bool) {
	w, edr, ok := orderPair(a, b)
	if !ok {
		return CorrelatedIncident{}, false
	}
	if edr.Category != "ueba" && !strings.HasPrefix(strings.ToLower(edr.RuleID), "ueba/") {
		return CorrelatedIncident{}, false
	}
	if severityRank(w.Severity) < severityRank("medium") {
		return CorrelatedIncident{}, false
	}
	shared := []string{"host:" + w.HostID}
	if edr.ProcessName != "" {
		shared = append(shared, "process:"+edr.ProcessName)
	}
	return buildIncident("corr-wazuh-alert-alcazaba-ueba",
		"Wazuh alert correlated with AlcazabaEDR UEBA behavioral anomaly",
		fmt.Sprintf("Wazuh raised %q (%s) during the same window as AlcazabaEDR behavioral anomaly %q on host %s.", w.Title, w.Severity, edr.Title, w.HostID),
		w, edr, shared, false), true
}

// 7. Cross-platform kill-chain progression with distinct MITRE ATT&CK techniques.
func matchCrossPlatformKillChain(a, b Signal, _ []Signal) (CorrelatedIncident, bool) {
	w, edr, ok := orderPair(a, b)
	if !ok {
		return CorrelatedIncident{}, false
	}
	if len(w.MitreTechniques) == 0 || len(edr.MitreTechniques) == 0 {
		return CorrelatedIncident{}, false
	}
	// Require at least medium severity on both sides to avoid noisy kill-chain joins.
	if severityRank(w.Severity) < severityRank("medium") || severityRank(edr.Severity) < severityRank("medium") {
		return CorrelatedIncident{}, false
	}
	wSet := make(map[string]bool, len(w.MitreTechniques))
	for _, t := range w.MitreTechniques {
		wSet[strings.ToUpper(t)] = true
	}
	distinct := false
	for _, t := range edr.MitreTechniques {
		if !wSet[strings.ToUpper(t)] {
			distinct = true
			break
		}
	}
	if !distinct {
		return CorrelatedIncident{}, false
	}
	shared := []string{"host:" + w.HostID}
	return buildIncident("corr-cross-platform-killchain",
		"Cross-platform MITRE ATT&CK progression (Wazuh + AlcazabaEDR)",
		fmt.Sprintf("Independent detections with distinct MITRE ATT&CK techniques occurred across Wazuh (%s) and AlcazabaEDR (%s) on host %s.", strings.Join(w.MitreTechniques, ","), strings.Join(edr.MitreTechniques, ","), w.HostID),
		w, edr, shared, false), true
}

func buildIncident(ruleID, title, explanation string, w, edr Signal, shared []string, allowMultiStageBump bool) CorrelatedIncident {
	// Strict anti-inflation policy: base severity equals the max of independent evidences.
	// Only multi-stage verified script+persistence chains may preserve high when both sides are medium+.
	wRank := severityRank(w.Severity)
	eRank := severityRank(edr.Severity)
	maxRank := wRank
	if eRank > maxRank {
		maxRank = eRank
	}
	if allowMultiStageBump && wRank >= 2 && eRank >= 2 && maxRank < 3 {
		maxRank = 3
	}
	sev := rankToSeverity(maxRank)

	timeline := []Signal{w, edr}
	sort.Slice(timeline, func(i, j int) bool {
		return timeline[i].Timestamp.Before(timeline[j].Timestamp)
	})

	mitre := mergeUniqueStrings(w.MitreTechniques, edr.MitreTechniques)
	firstSeen := timeline[0].Timestamp
	lastSeen := timeline[len(timeline)-1].Timestamp

	corrKey := fmt.Sprintf("%s|%s|%s", strings.ToLower(w.HostID), ruleID, strings.Join(sortedUnique(shared), ","))
	sum := sha256.Sum256([]byte(corrKey))
	shortHash := hex.EncodeToString(sum[:])[:12]

	return CorrelatedIncident{
		IncidentID:      "xinc_" + shortHash,
		CorrelationID:   "xcorr_" + shortHash,
		CorrelationRule: ruleID,
		HostID:          edr.HostID,
		WazuhAgentID:    w.WazuhAgentID,
		Title:           title,
		Severity:        sev,
		Status:          "new",
		Explanation:     explanation,
		Platforms:       []string{"alcazaba", "wazuh"},
		SharedEntities:  sortedUnique(shared),
		MitreTechniques: mitre,
		FirstSeen:       firstSeen,
		LastSeen:        lastSeen,
		Timeline:        timeline,
	}
}

func (c *CrossPlatformCorrelator) upsertIncidentLocked(inc CorrelatedIncident) CorrelatedIncident {
	existing, ok := c.incidents[inc.IncidentID]
	if !ok {
		if len(c.incidents) >= maxStoredIncidents {
			// Evict oldest incident.
			var oldestKey string
			var oldestTime time.Time
			for k, v := range c.incidents {
				if oldestKey == "" || v.LastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.LastSeen
				}
			}
			if oldestKey != "" {
				delete(c.incidents, oldestKey)
			}
		}
		copyInc := inc
		c.incidents[inc.IncidentID] = &copyInc
		return copyInc
	}

	// Merge timeline and entities without inflating severity beyond real evidence.
	seenIDs := make(map[string]bool, len(existing.Timeline))
	for _, s := range existing.Timeline {
		seenIDs[s.ID] = true
	}
	for _, s := range inc.Timeline {
		if !seenIDs[s.ID] {
			existing.Timeline = append(existing.Timeline, s)
			seenIDs[s.ID] = true
		}
	}
	sort.Slice(existing.Timeline, func(i, j int) bool {
		return existing.Timeline[i].Timestamp.Before(existing.Timeline[j].Timestamp)
	})
	if inc.FirstSeen.Before(existing.FirstSeen) {
		existing.FirstSeen = inc.FirstSeen
	}
	if inc.LastSeen.After(existing.LastSeen) {
		existing.LastSeen = inc.LastSeen
	}
	if severityRank(inc.Severity) > severityRank(existing.Severity) {
		existing.Severity = inc.Severity
	}
	existing.SharedEntities = mergeUniqueStrings(existing.SharedEntities, inc.SharedEntities)
	existing.MitreTechniques = mergeUniqueStrings(existing.MitreTechniques, inc.MitreTechniques)
	if existing.WazuhAgentID == "" {
		existing.WazuhAgentID = inc.WazuhAgentID
	}
	return *existing
}

func (c *CrossPlatformCorrelator) ListIncidents() []CorrelatedIncident {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]CorrelatedIncident, 0, len(c.incidents))
	for _, v := range c.incidents {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

func (c *CrossPlatformCorrelator) GetIncident(id string) (CorrelatedIncident, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if inc, ok := c.incidents[id]; ok {
		return *inc, true
	}
	for _, inc := range c.incidents {
		if inc.CorrelationID == id {
			return *inc, true
		}
	}
	return CorrelatedIncident{}, false
}

func (c *CrossPlatformCorrelator) Count() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.incidents)
}

func rankToSeverity(rank int) string {
	switch {
	case rank >= 4:
		return "critical"
	case rank == 3:
		return "high"
	case rank == 2:
		return "medium"
	default:
		return "low"
	}
}

func sameFilePath(a, b string) bool {
	a = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(a), `\`, "/"))
	b = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(b), `\`, "/"))
	return a != "" && b != "" && a == b
}

func baseName(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	return filepath.Base(p)
}

func hasMitrePrefix(list []string, prefixes ...string) bool {
	for _, t := range list {
		up := strings.ToUpper(strings.TrimSpace(t))
		for _, p := range prefixes {
			if strings.HasPrefix(up, p) {
				return true
			}
		}
	}
	return false
}

func nonEmptySlice(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			item = strings.TrimSpace(item)
			if item != "" && !seen[item] {
				seen[item] = true
				out = append(out, item)
			}
		}
	}
	sort.Strings(out)
	return out
}

func sortedUnique(in []string) []string {
	return mergeUniqueStrings(in, nil)
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
