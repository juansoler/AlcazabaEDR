package pipeline

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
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
			if isShellName(prev.Process.Name) && isOfficeOrBrowserParent(prev.Process.ParentName, prev.Process.ParentPath) {
				return SequenceMatch{
					RuleID:      "seq-office-shell-net",
					Title:       "Sequence: Document/Browser Spawned Shell Making External Connection",
					Severity:    "critical",
					Score:       95,
					Description: fmt.Sprintf("Parent %q spawned %q (PID %d), followed within 60s by outbound connection to %s:%d.", prev.Process.ParentName, prev.Process.Name, prev.Process.PID, ev.Network.DstIP, ev.Network.DstPort),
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
	}
	return SequenceMatch{}, false
}

func (s *SequenceCorrelator) checkDropperExecution(ev *NormalizedEvent, hist []*NormalizedEvent) (SequenceMatch, bool) {
	if ev.Type != EventTypeProcess || ev.Process == nil || strings.TrimSpace(ev.Process.Path) == "" {
		return SequenceMatch{}, false
	}
	execPath := strings.ToLower(strings.TrimSpace(ev.Process.Path))
	windowStart := ev.Timestamp.Add(-120 * time.Second)
	for i := len(hist) - 1; i >= 0; i-- {
		prev := hist[i]
		if prev.Timestamp.Before(windowStart) {
			break
		}
		if prev.Type == EventTypeHash && prev.Hash != nil && prev.Hash.FilePath != "" {
			if strings.EqualFold(strings.TrimSpace(prev.Hash.FilePath), execPath) {
				return SequenceMatch{
					RuleID:      "seq-dropper-exec",
					Title:       "Sequence: Newly Dropped File Executed",
					Severity:    "high",
					Score:       85,
					Description: fmt.Sprintf("File %q was observed on disk and executed as PID %d within 120s.", ev.Process.Path, ev.Process.PID),
					MitreTags:   []string{"attack.execution", "attack.t1204"},
					EventData: map[string]interface{}{
						"pid":          ev.Process.PID,
						"process_name": ev.Process.Name,
						"path":         ev.Process.Path,
						"sha256":       prev.Hash.SHA256,
					},
				}, true
			}
		}
	}
	return SequenceMatch{}, false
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
			return SequenceMatch{
				RuleID:      "seq-discovery-exfil",
				Title:       "Sequence: Recon/Credential Tool Followed by External Connection",
				Severity:    "high",
				Score:       82,
				Description: fmt.Sprintf("Recon/credential tool %q ran on host, followed within 90s by external connection to %s:%d.", prev.Process.Name, ev.Network.DstIP, ev.Network.DstPort),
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
		return e != nil && e.Type == EventTypeHash && e.Hash != nil && strings.HasPrefix(e.Hash.ProcessName, "beh:")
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
