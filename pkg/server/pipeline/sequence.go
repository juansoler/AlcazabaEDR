package pipeline

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
)

const (
	seqMaxEventsPerHost = 256
	seqMaxAge           = 5 * time.Minute
	seqCooldown         = 2 * time.Minute
)

// SequenceMatch describes a multi-event attack chain detected within a time window.
type SequenceMatch struct {
	RuleID      string
	Title       string
	Severity    string
	Score       float64
	Description string
	MitreTags   []string
	EventData   map[string]interface{}
}

// SequenceCorrelator detects EQL-style multi-stage behavioral sequences per host
// (e.g. Office -> Shell -> Outbound Network, File Drop -> Execution, Recon -> Exfil).
type SequenceCorrelator struct {
	mu           sync.Mutex
	history      map[string][]*NormalizedEvent
	lastFired    map[string]time.Time
	maxHostCount int
}

// NewSequenceCorrelator creates a bounded per-host sequence correlator.
func NewSequenceCorrelator() *SequenceCorrelator {
	return &SequenceCorrelator{
		history:      make(map[string][]*NormalizedEvent),
		lastFired:    make(map[string]time.Time),
		maxHostCount: 128,
	}
}

// Evaluate records ev for its host and returns any multi-event attack chains completed by ev.
func (s *SequenceCorrelator) Evaluate(ev *NormalizedEvent) []SequenceMatch {
	if ev == nil || ev.HostID == "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	hist := s.pruneAndAppend(ev)
	var matches []SequenceMatch

	if m, ok := s.checkOfficeShellNetwork(ev, hist); ok && s.allowFire(ev.HostID, m.RuleID, ev.Timestamp) {
		matches = append(matches, m)
	}
	if m, ok := s.checkDropperExecution(ev, hist); ok && s.allowFire(ev.HostID, m.RuleID, ev.Timestamp) {
		matches = append(matches, m)
	}
	if m, ok := s.checkDiscoveryExfil(ev, hist); ok && s.allowFire(ev.HostID, m.RuleID, ev.Timestamp) {
		matches = append(matches, m)
	}
	if m, ok := s.checkRansomwarePrecursor(ev, hist); ok && s.allowFire(ev.HostID, m.RuleID, ev.Timestamp) {
		matches = append(matches, m)
	}
	if m, ok := s.checkReconBurst(ev, hist); ok && s.allowFire(ev.HostID, m.RuleID, ev.Timestamp) {
		matches = append(matches, m)
	}
	if m, ok := s.checkUserWritableExecEgress(ev, hist); ok && s.allowFire(ev.HostID, m.RuleID, ev.Timestamp) {
		matches = append(matches, m)
	}
	if m, ok := s.checkInfostealerExfil(ev, hist); ok && s.allowFire(ev.HostID, m.RuleID, ev.Timestamp) {
		matches = append(matches, m)
	}
	if m, ok := s.checkServiceExploitEgress(ev, hist); ok && s.allowFire(ev.HostID, m.RuleID, ev.Timestamp) {
		matches = append(matches, m)
	}

	return matches
}

func (s *SequenceCorrelator) pruneAndAppend(ev *NormalizedEvent) []*NormalizedEvent {
	if len(s.history) > s.maxHostCount {
		cutoff := ev.Timestamp.Add(-seqMaxAge)
		for host, list := range s.history {
			if len(list) == 0 || list[len(list)-1].Timestamp.Before(cutoff) {
				delete(s.history, host)
			}
		}
	}

	cutoff := ev.Timestamp.Add(-seqMaxAge)
	prev := s.history[ev.HostID]
	kept := prev[:0]
	for _, item := range prev {
		if !item.Timestamp.Before(cutoff) {
			kept = append(kept, item)
		}
	}
	kept = append(kept, ev)
	if len(kept) > seqMaxEventsPerHost {
		kept = kept[len(kept)-seqMaxEventsPerHost:]
	}
	s.history[ev.HostID] = kept
	return kept
}

func (s *SequenceCorrelator) allowFire(hostID, ruleID string, now time.Time) bool {
	if len(s.lastFired) > 2048 {
		for k, ts := range s.lastFired {
			if now.Sub(ts) >= seqCooldown {
				delete(s.lastFired, k)
			}
		}
	}
	key := hostID + "|" + ruleID
	if last, ok := s.lastFired[key]; ok && now.Sub(last) < seqCooldown {
		return false
	}
	s.lastFired[key] = now
	return true
}

func (s *SequenceCorrelator) checkOfficeShellNetwork(ev *NormalizedEvent, hist []*NormalizedEvent) (SequenceMatch, bool) {
	if ev.Type != EventTypeNetwork || ev.Network == nil || !isExternalIP(ev.Network.DstAddr) {
		return SequenceMatch{}, false
	}
	windowStart := ev.Timestamp.Add(-60 * time.Second)
	for i := len(hist) - 1; i >= 0; i-- {
		prev := hist[i]
		if prev.Timestamp.Before(windowStart) {
			break
		}
		if prev.Type == EventTypeProcess && prev.Process != nil {
			if !isShellName(prev.Process.Name) || !isOfficeOrBrowserParent(prev.Process.ParentName, prev.Process.ParentPath) {
				continue
			}
			if isBenignBrowserNativeMessaging(prev.Process) {
				continue
			}
			if !isDescendantOrSelfPID(hist, prev.Process.PID, ev.Network.PID) {
				continue
			}
			return SequenceMatch{
				RuleID:      "seq-office-shell-net",
				Title:       "Sequence: Document/Browser Spawned Shell Making External Connection",
				Severity:    "critical",
				Score:       95,
				Description: fmt.Sprintf("Parent %q spawned %q (PID %d), followed within 60s by outbound connection to %s:%d in the same execution tree.", prev.Process.ParentName, prev.Process.Name, prev.Process.PID, ev.Network.DstIP, ev.Network.DstPort),
				MitreTags:   []string{"attack.initial_access", "attack.t1566", "attack.execution", "attack.t1059"},
				EventData: map[string]interface{}{
					"pid":            prev.Process.PID,
					"process_name":   prev.Process.Name,
					"parent_name":    prev.Process.ParentName,
					"remote_address": ev.Network.DstIP,
					"remote_port":    ev.Network.DstPort,
				},
			}, true
		}
	}
	return SequenceMatch{}, false
}

func (s *SequenceCorrelator) checkDropperExecution(ev *NormalizedEvent, hist []*NormalizedEvent) (SequenceMatch, bool) {
	if ev.Type != EventTypeProcess || ev.Process == nil || strings.TrimSpace(ev.Process.Path) == "" {
		return SequenceMatch{}, false
	}
	execPath := strings.TrimSpace(ev.Process.Path)
	normExecPath := strings.ToLower(normalizePath(execPath))
	windowStart := ev.Timestamp.Add(-120 * time.Second)
	for i := len(hist) - 1; i >= 0; i-- {
		prev := hist[i]
		if prev.Timestamp.Before(windowStart) {
			break
		}
		if prev.Type != EventTypeHash || !isDropEligibleHashEvent(prev.Hash) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(prev.Hash.FilePath), execPath) {
			continue
		}

		dropMeta, _ := common.DecodeFileDropMetadata(prev.Hash.ProcessName)
		base := strings.ToLower(baseName(normExecPath))
		inUserWritable := isUserWritableDropPath(normExecPath)
		inServicingDir := isWindowsServicingDir(normExecPath)
		inProgramFiles := isProtectedProgramFilesPath(normExecPath)
		isServicingBin := isKnownWindowsServicingBinary(base)
		expectedSysParent := isExpectedWindowsServicingParent(ev.Process.ParentName, ev.Process.ParentPath)
		suspiciousParent := isSuspiciousDropperParent(ev.Process.ParentName, ev.Process.ParentPath)
		suspiciousCmd := hasSuspiciousDropperCommandLine(ev.Process.CommandLine)
		suspiciousLineage := hasSuspiciousLineage(ev.EnrichedData["lineage_chain"])
		creatorImage := ""
		if dropMeta != nil {
			creatorImage = strings.TrimSpace(dropMeta.CreatorImage)
		}
		expectedCreator := creatorImage == "" || isExpectedWindowsServicingParent(creatorImage, creatorImage)
		sigChecked := dropMeta != nil && dropMeta.SigChecked
		signedValid := dropMeta != nil && dropMeta.SignedValid
		microsoftSigned := signedValid && common.IsMicrosoftSigner(dropMeta.Signer)

		// Legitimate Windows OS servicing suppression: requires ALL contextual
		// signals (known servicing binary + protected OS servicing directory +
		// expected system parent + expected creator + clean cmdline + clean
		// lineage + zero heuristic score + valid Microsoft signature when checked).
		if isServicingBin && inServicingDir && expectedSysParent && !suspiciousParent &&
			expectedCreator && !suspiciousCmd && !suspiciousLineage && ev.Score == 0 {
			if !sigChecked || microsoftSigned {
				return SequenceMatch{}, false
			}
		}

		score := 80.0
		if inUserWritable {
			score = 85.0
		} else if inServicingDir || inProgramFiles {
			score = 65.0
		}

		if sigChecked && !signedValid {
			score += 15
			if isServicingBin && inServicingDir && score < 95 {
				score = 95
			}
		} else if sigChecked && !microsoftSigned && isServicingBin && inServicingDir {
			if score < 95 {
				score = 95
			}
		} else if sigChecked && microsoftSigned && !suspiciousParent && !suspiciousCmd {
			score -= 20
		}

		if suspiciousParent {
			score += 15
		}
		if suspiciousCmd {
			score += 10
		}
		if ev.Score >= 25 {
			score += 10
		}
		if score < 20 {
			score = 20
		}
		if score > 100 {
			score = 100
		}

		severity := "low"
		switch {
		case score >= 90:
			severity = "critical"
		case score >= 75:
			severity = "high"
		case score >= 50:
			severity = "medium"
		}

		mitreTags := []string{"attack.execution", "attack.t1204"}
		if expectedSysParent && !inUserWritable && !suspiciousParent {
			mitreTags = []string{"attack.execution", "attack.t1569.002"}
		}

		sha := prev.Hash.SHA256
		if sha == "" {
			sha = ev.Process.Hash
		}
		evData := map[string]interface{}{
			"pid":          ev.Process.PID,
			"process_name": ev.Process.Name,
			"path":         ev.Process.Path,
			"sha256":       sha,
			"parent_name":  ev.Process.ParentName,
			"parent_path":  ev.Process.ParentPath,
			"command_line": ev.Process.CommandLine,
			"user":         ev.Process.User,
		}
		if creatorImage != "" {
			evData["creator_image"] = creatorImage
		}
		if sigChecked {
			evData["sig_checked"] = true
			evData["signed_valid"] = signedValid
			evData["catalog_signed"] = dropMeta.CatalogSigned
			if dropMeta.Signer != "" {
				evData["signer"] = dropMeta.Signer
			}
		}

		return SequenceMatch{
			RuleID:      "seq-dropper-exec",
			Title:       "Sequence: Newly Dropped File Executed",
			Severity:    severity,
			Score:       score,
			Description: fmt.Sprintf("File %q was observed on disk and executed as PID %d within 120s.", ev.Process.Path, ev.Process.PID),
			MitreTags:   mitreTags,
			EventData:   evData,
		}, true
	}
	return SequenceMatch{}, false
}

func isDropEligibleHashEvent(h *HashInfo) bool {
	if h == nil || strings.TrimSpace(h.FilePath) == "" {
		return false
	}
	pn := h.ProcessName
	if strings.HasPrefix(pn, "reg:") ||
		strings.HasPrefix(pn, common.BehaviorEventPrefix) ||
		strings.HasPrefix(pn, common.URLEventPrefix) ||
		strings.HasPrefix(pn, common.EmailEventPrefix) ||
		strings.HasPrefix(pn, "yara:") ||
		strings.HasPrefix(pn, "vpatch:") ||
		strings.HasPrefix(pn, "fim:deleted") {
		return false
	}
	return true
}

func isWindowsServicingDir(normLowerPath string) bool {
	if len(normLowerPath) < 4 || normLowerPath[1] != ':' {
		return false
	}
	rest := normLowerPath[2:]
	for _, prefix := range []string{
		`\windows\winsxs\`,
		`\windows\servicing\`,
		`\windows\system32\`,
		`\windows\syswow64\`,
		`\windows\microsoft.net\`,
	} {
		if strings.HasPrefix(rest, prefix) {
			return true
		}
	}
	return false
}

func isProtectedProgramFilesPath(normLowerPath string) bool {
	if len(normLowerPath) < 4 || normLowerPath[1] != ':' {
		return false
	}
	rest := normLowerPath[2:]
	return strings.HasPrefix(rest, `\program files\`) || strings.HasPrefix(rest, `\program files (x86)\`)
}

func isUserWritableDropPath(normLowerPath string) bool {
	return userWritableDir(normLowerPath) != "" || strings.Contains(normLowerPath, `\appdata\`)
}

func isKnownWindowsServicingBinary(lowerBaseName string) bool {
	switch lowerBaseName {
	case "tiworker.exe", "trustedinstaller.exe", "mousocoreworker.exe", "usoclient.exe",
		"waasmedicagent.exe", "musnotification.exe", "musnotificationux.exe",
		"dismhost.exe", "dism.exe", "wuauclt.exe", "ngen.exe", "ngentask.exe",
		"mscorsvw.exe", "compattelrunner.exe", "msiexec.exe":
		return true
	default:
		return false
	}
}

func isExpectedWindowsServicingParent(parentName, parentPath string) bool {
	candidate := strings.TrimSpace(parentPath)
	if candidate == "" {
		candidate = strings.TrimSpace(parentName)
	}
	if candidate == "" {
		return false
	}
	switch strings.ToLower(baseName(candidate)) {
	case "svchost.exe", "services.exe", "trustedinstaller.exe", "tiworker.exe",
		"mousocoreworker.exe", "dismhost.exe", "dism.exe", "wininit.exe",
		"msiexec.exe", "wuauclt.exe":
		return true
	default:
		return false
	}
}

func isSuspiciousDropperParent(parentName, parentPath string) bool {
	name := strings.ToLower(baseName(strings.TrimSpace(parentName)))
	if isShellName(name) || isOfficeOrBrowserParent(parentName, parentPath) {
		return true
	}
	switch name {
	case "wmiprvse.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe":
		return true
	}
	if parentPath != "" {
		pName := strings.ToLower(baseName(strings.TrimSpace(parentPath)))
		if isShellName(pName) {
			return true
		}
		switch pName {
		case "wmiprvse.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe":
			return true
		}
	}
	return false
}

func hasSuspiciousDropperCommandLine(cmdline string) bool {
	lower := strings.ToLower(strings.TrimSpace(cmdline))
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		" -enc", " /enc", "-encodedcommand", "downloadstring", "downloadfile",
		"invoke-expression", "iex(", "frombase64string", "http://", "https://",
		`\\`, "&", "|", ";", `\temp\`, `\appdata\`, `\users\public\`,
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func hasSuspiciousLineage(raw interface{}) bool {
	chain, ok := raw.(string)
	if !ok || strings.TrimSpace(chain) == "" {
		return false
	}
	lower := strings.ToLower(chain)
	for _, marker := range []string{
		"powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta",
		"winword", "excel", "powerpnt", "outlook", "chrome.exe", "msedge.exe", "firefox.exe",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func (s *SequenceCorrelator) checkDiscoveryExfil(ev *NormalizedEvent, hist []*NormalizedEvent) (SequenceMatch, bool) {
	if ev.Type != EventTypeNetwork || ev.Network == nil || !isExternalIP(ev.Network.DstAddr) {
		return SequenceMatch{}, false
	}
	windowStart := ev.Timestamp.Add(-90 * time.Second)
	for i := len(hist) - 1; i >= 0; i-- {
		prev := hist[i]
		if prev.Timestamp.Before(windowStart) {
			break
		}
		if prev.Type == EventTypeProcess && prev.Process != nil && isDiscoveryOrCredTool(prev.Process.Name) {
			if !isSameAttackSubtree(hist, prev.Process, ev.Network.PID) {
				continue
			}
			return SequenceMatch{
				RuleID:      "seq-discovery-exfil",
				Title:       "Sequence: Recon/Credential Tool Followed by External Connection",
				Severity:    "high",
				Score:       82,
				Description: fmt.Sprintf("Recon/credential tool %q (PID %d) ran on host, followed within 90s by external connection to %s:%d in the same execution tree.", prev.Process.Name, prev.Process.PID, ev.Network.DstIP, ev.Network.DstPort),
				MitreTags:   []string{"attack.credential_access", "attack.t1003", "attack.exfiltration", "attack.t1041"},
				EventData: map[string]interface{}{
					"pid":            prev.Process.PID,
					"process_name":   prev.Process.Name,
					"remote_address": ev.Network.DstIP,
					"remote_port":    ev.Network.DstPort,
				},
			}, true
		}
	}
	return SequenceMatch{}, false
}

func (s *SequenceCorrelator) checkReconBurst(ev *NormalizedEvent, hist []*NormalizedEvent) (SequenceMatch, bool) {
	if ev.Type != EventTypeProcess || ev.Process == nil || !isReconBurstTool(ev.Process.Name) {
		return SequenceMatch{}, false
	}
	groupPPID := ev.Process.PPID
	if groupPPID <= 4 || isRootDispatcher(ev.Process.ParentName) {
		return SequenceMatch{}, false
	}
	windowStart := ev.Timestamp.Add(-60 * time.Second)
	seenTools := make(map[string]bool, 4)
	var toolList []string
	for i := len(hist) - 1; i >= 0; i-- {
		prev := hist[i]
		if prev.Timestamp.Before(windowStart) {
			break
		}
		if prev.Type == EventTypeProcess && prev.Process != nil && prev.Process.PPID == groupPPID && isReconBurstTool(prev.Process.Name) {
			tool := strings.ToLower(baseName(prev.Process.Name))
			if !seenTools[tool] {
				seenTools[tool] = true
				toolList = append(toolList, tool)
			}
		}
	}
	if len(seenTools) < 3 {
		return SequenceMatch{}, false
	}
	return SequenceMatch{
		RuleID:      "seq-recon-burst",
		Title:       "Sequence: Automated Discovery / Reconnaissance Burst in Process Tree",
		Severity:    "high",
		Score:       80,
		Description: fmt.Sprintf("Parent PID %d (%q) executed %d distinct discovery commands within 60s: %s.", groupPPID, ev.Process.ParentName, len(toolList), strings.Join(toolList, ", ")),
		MitreTags:   []string{"attack.discovery", "attack.t1087", "attack.t1082", "attack.t1016"},
		EventData: map[string]interface{}{
			"pid":          ev.Process.PID,
			"parent_pid":   groupPPID,
			"parent_name":  ev.Process.ParentName,
			"process_name": ev.Process.Name,
			"recon_tools":  toolList,
		},
	}, true
}

func (s *SequenceCorrelator) checkUserWritableExecEgress(ev *NormalizedEvent, hist []*NormalizedEvent) (SequenceMatch, bool) {
	if ev.Type != EventTypeNetwork || ev.Network == nil || !isExternalIP(ev.Network.DstAddr) {
		return SequenceMatch{}, false
	}
	windowStart := ev.Timestamp.Add(-120 * time.Second)
	for i := len(hist) - 1; i >= 0; i-- {
		prev := hist[i]
		if prev.Timestamp.Before(windowStart) {
			break
		}
		if prev.Type != EventTypeProcess || prev.Process == nil || prev.Process.Path == "" {
			continue
		}
		lowerPath := strings.ToLower(prev.Process.Path)
		if userWritableDir(lowerPath) == "" {
			continue
		}
		// Skip ephemeral `go test` binaries compiled by the Go toolchain under Temp/go-build*.
		if (strings.Contains(lowerPath, `\go-build`) && strings.HasSuffix(lowerPath, ".test.exe")) ||
			(strings.Contains(lowerPath, "/go-build") && strings.HasSuffix(lowerPath, ".test")) {
			continue
		}
		if !isDescendantOrSelfPID(hist, prev.Process.PID, ev.Network.PID) {
			continue
		}
		return SequenceMatch{
			RuleID:      "seq-temp-exec-egress",
			Title:       "Sequence: Binary Executed from User-Writable Path Initiated External Egress",
			Severity:    "high",
			Score:       84,
			Description: fmt.Sprintf("Executable %q (PID %d) started from a user-writable directory and connected externally to %s:%d within 120s.", prev.Process.Path, prev.Process.PID, ev.Network.DstIP, ev.Network.DstPort),
			MitreTags:   []string{"attack.command_and_control", "attack.t1071.001", "attack.exfiltration", "attack.t1041"},
			EventData: map[string]interface{}{
				"pid":            prev.Process.PID,
				"process_name":   prev.Process.Name,
				"path":           prev.Process.Path,
				"remote_address": ev.Network.DstIP,
				"remote_port":    ev.Network.DstPort,
			},
		}, true
	}
	return SequenceMatch{}, false
}

func isDescendantOrSelfPID(hist []*NormalizedEvent, rootPID, targetPID int) bool {
	if rootPID <= 0 || targetPID <= 0 {
		return false
	}
	if rootPID == targetPID {
		return true
	}
	parentByPID := make(map[int]int, len(hist))
	for _, item := range hist {
		if item.Type == EventTypeProcess && item.Process != nil && item.Process.PID > 0 && item.Process.PPID > 0 {
			parentByPID[item.Process.PID] = item.Process.PPID
		}
	}
	curr := targetPID
	for depth := 0; depth < 8 && curr > 0; depth++ {
		if curr == rootPID {
			return true
		}
		curr = parentByPID[curr]
	}
	return false
}

func isSameAttackSubtree(hist []*NormalizedEvent, proc *ProcessInfo, netPID int) bool {
	if proc == nil || proc.PID <= 0 || netPID <= 0 {
		return false
	}
	if isDescendantOrSelfPID(hist, proc.PID, netPID) {
		return true
	}
	if proc.PPID > 4 && !isRootDispatcher(proc.ParentName) {
		if netPID == proc.PPID || isDescendantOrSelfPID(hist, proc.PPID, netPID) {
			return true
		}
	}
	return false
}

func isBenignBrowserNativeMessaging(proc *ProcessInfo) bool {
	if proc == nil {
		return false
	}
	parent := strings.ToLower(baseName(proc.ParentName))
	switch parent {
	case "chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "vivaldi.exe":
	default:
		return false
	}
	if !strings.EqualFold(baseName(proc.Name), "cmd.exe") {
		return false
	}
	cmd := strings.ToLower(strings.TrimSpace(proc.CommandLine))
	if !strings.Contains(cmd, `/d /s /c`) {
		return false
	}
	if !strings.Contains(cmd, `:\program files\`) && !strings.Contains(cmd, `:\program files (x86)\`) {
		return false
	}
	for _, sep := range []string{"&", "|", ";", "powershell", "pwsh", "mshta", "rundll32", "regsvr32", "curl ", "wget "} {
		if strings.Contains(cmd, sep) {
			return false
		}
	}
	return true
}

func isReconBurstTool(name string) bool {
	switch strings.ToLower(baseName(strings.TrimSpace(name))) {
	case "whoami.exe", "whoami", "nltest.exe", "net.exe", "net1.exe", "dsquery.exe",
		"ipconfig.exe", "systeminfo.exe", "quser.exe", "qwinsta.exe", "tasklist.exe",
		"id", "uname", "arp.exe", "arp":
		return true
	default:
		return false
	}
}

func isExternalIP(addr netip.Addr) bool {
	return addr.IsValid() && !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast()
}

func isShellName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash", "sh", "zsh":
		return true
	}
	return false
}

func isOfficeOrBrowserParent(parentName, parentPath string) bool {
	combined := strings.ToLower(parentName + " " + parentPath)
	for _, marker := range []string{
		"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
		"acrord32.exe", "foxit", "chrome.exe", "msedge.exe", "firefox.exe",
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

func isDiscoveryOrCredTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "whoami.exe", "whoami", "nltest.exe", "procdump.exe", "procdump64.exe",
		"mimikatz.exe", "net.exe", "net1.exe", "dsquery.exe":
		return true
	}
	return false
}

func (s *SequenceCorrelator) checkRansomwarePrecursor(ev *NormalizedEvent, hist []*NormalizedEvent) (SequenceMatch, bool) {
	isBehaviorRansom := func(e *NormalizedEvent) bool {
		if e == nil || e.Type != EventTypeHash || e.Hash == nil {
			return false
		}
		payload, ok := common.DecodeBehaviorPayload(e.Hash.ProcessName)
		if !ok {
			return false
		}
		switch payload.Kind {
		case common.BehaviorCanaryHit, common.BehaviorEntropyBurst, common.BehaviorMassRename, common.BehaviorRansomNote:
			return true
		default:
			return false
		}
	}
	isPrecursorProc := func(e *NormalizedEvent) bool {
		if e == nil || e.Type != EventTypeProcess || e.Process == nil {
			return false
		}
		cmd := strings.ToLower(e.Process.Name + " " + e.Process.CommandLine)
		for _, marker := range []string{
			"vssadmin", "shadowcopy", "wbadmin", "bcdedit",
			"net stop", "sc stop", "systemctl stop",
		} {
			if strings.Contains(cmd, marker) {
				if marker == "net stop" || marker == "sc stop" || marker == "systemctl stop" {
					for _, svc := range []string{"sql", "veeam", "backup", "vss", "exchange", "postgres", "mysql", "mongo"} {
						if strings.Contains(cmd, svc) {
							return true
						}
					}
					return false
				}
				return true
			}
		}
		return false
	}

	var precursorEv, behEv *NormalizedEvent
	windowStart := ev.Timestamp.Add(-5 * time.Minute)
	if isBehaviorRansom(ev) {
		behEv = ev
		for i := len(hist) - 1; i >= 0; i-- {
			if hist[i].Timestamp.Before(windowStart) {
				break
			}
			if isPrecursorProc(hist[i]) {
				precursorEv = hist[i]
				break
			}
		}
	} else if isPrecursorProc(ev) {
		precursorEv = ev
		for i := len(hist) - 1; i >= 0; i-- {
			if hist[i].Timestamp.Before(windowStart) {
				break
			}
			if isBehaviorRansom(hist[i]) {
				behEv = hist[i]
				break
			}
		}
	}
	if precursorEv == nil || behEv == nil {
		return SequenceMatch{}, false
	}

	return SequenceMatch{
		RuleID:      "seq-ransomware-precursor",
		Title:       "Sequence: Ransomware Precursor (Shadow Copy / Backup Tampering) + File/Resource Burst",
		Severity:    "critical",
		Score:       95,
		Description: fmt.Sprintf("Host %s ran precursor command %q (%s) and exhibited ransomware behavior within 5 minutes.", ev.HostID, precursorEv.Process.Name, precursorEv.Process.CommandLine),
		MitreTags:   []string{"attack.impact", "attack.t1490", "attack.t1486"},
		EventData: map[string]interface{}{
			"pid":          precursorEv.Process.PID,
			"process_name": precursorEv.Process.Name,
			"command_line": precursorEv.Process.CommandLine,
			"file_path":    behEv.Hash.FilePath,
		},
	}, true
}

func (s *SequenceCorrelator) checkInfostealerExfil(ev *NormalizedEvent, hist []*NormalizedEvent) (SequenceMatch, bool) {
	if ev.Type != EventTypeNetwork || ev.Network == nil || !isExternalIP(ev.Network.DstAddr) {
		return SequenceMatch{}, false
	}
	windowStart := ev.Timestamp.Add(-120 * time.Second)
	for i := len(hist) - 1; i >= 0; i-- {
		prev := hist[i]
		if prev.Timestamp.Before(windowStart) {
			break
		}
		if prev.Type == EventTypeProcess && prev.Process != nil {
			if !hasInfostealerVaultAccess(strings.ToLower(baseName(prev.Process.Name)), prev.Process.CommandLine) {
				continue
			}
			if !isDescendantOrSelfPID(hist, prev.Process.PID, ev.Network.PID) {
				continue
			}
			return SequenceMatch{
				RuleID:      "seq-infostealer-exfil",
				Title:       "Sequence: Credential Vault Access Followed by External Exfiltration",
				Severity:    "critical",
				Score:       95,
				Description: fmt.Sprintf("Process %q (PID %d) accessed credential vaults and sent outbound traffic to %s:%d within 120s.", prev.Process.Name, prev.Process.PID, ev.Network.DstIP, ev.Network.DstPort),
				MitreTags:   []string{"attack.credential_access", "attack.t1555.003", "attack.exfiltration", "attack.t1041"},
				EventData: map[string]interface{}{
					"pid":            prev.Process.PID,
					"process_name":   prev.Process.Name,
					"remote_address": ev.Network.DstIP,
					"remote_port":    ev.Network.DstPort,
				},
			}, true
		}
	}
	return SequenceMatch{}, false
}

func (s *SequenceCorrelator) checkServiceExploitEgress(ev *NormalizedEvent, hist []*NormalizedEvent) (SequenceMatch, bool) {
	if ev.Type != EventTypeNetwork || ev.Network == nil || !isExternalIP(ev.Network.DstAddr) {
		return SequenceMatch{}, false
	}
	windowStart := ev.Timestamp.Add(-60 * time.Second)
	for i := len(hist) - 1; i >= 0; i-- {
		prev := hist[i]
		if prev.Timestamp.Before(windowStart) {
			break
		}
		if prev.Type == EventTypeProcess && prev.Process != nil {
			if !webServerSpawnsShell(baseName(prev.Process.ParentName), strings.ToLower(baseName(prev.Process.Name))) {
				continue
			}
			if !isDescendantOrSelfPID(hist, prev.Process.PID, ev.Network.PID) {
				continue
			}
			return SequenceMatch{
				RuleID:      "seq-cve-service-rce",
				Title:       "Sequence: Exposed Service RCE Shell Making External Connection",
				Severity:    "critical",
				Score:       95,
				Description: fmt.Sprintf("Service %q spawned %q (PID %d), followed within 60s by outbound connection to %s:%d.", prev.Process.ParentName, prev.Process.Name, prev.Process.PID, ev.Network.DstIP, ev.Network.DstPort),
				MitreTags:   []string{"attack.initial_access", "attack.t1190", "attack.execution", "attack.t1059"},
				EventData: map[string]interface{}{
					"pid":            prev.Process.PID,
					"process_name":   prev.Process.Name,
					"parent_name":    prev.Process.ParentName,
					"remote_address": ev.Network.DstIP,
					"remote_port":    ev.Network.DstPort,
				},
			}, true
		}
	}
	return SequenceMatch{}, false
}
