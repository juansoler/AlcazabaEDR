// Package detection implements the detection engines used by the server.
//
// The IOC engine raises alerts when a file hash reported by an agent matches
// an indicator published by a threat-intelligence feed (for example ThreatFox).
// An IOC hit is a lead for the operator; no destructive action is taken from
// it alone — that requires the human approval path shared with every other
// response action.
package detection

import (
	"context"
	"fmt"
	"sync"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/pipeline"
)

// IOCEngineName is the engine that raises alerts from the file indicators of
// a threat-intelligence feed.
const IOCEngineName = "threatfox"

// IOCEngineVersion is the version of the IOC engine that produced an alert.
const IOCEngineVersion = "1"

// FileIOCMatcher reports whether a file hash is a known malicious indicator.
// The server keeps the indicators in memory (cached feed), so the detection
// path never performs network I/O and never blocks event ingestion on a
// feed failure.
type FileIOCMatcher interface {
	MatchFileHash(hash string) (enrichment.IOC, bool)
}

// IOCEngine turns a matching indicator of compromise into an alert. It runs
// over the file hashes reported by the agent: the SHA-256 of a process image
// and the digest of a reported file.
//
// Alerts produced by this engine carry Source = SourceThreatFox,
// IOCType = "file" and IOCValue = the matched hash, so that the UI and the
// audit trail can tell a feed match apart from a Sigma match.
type IOCEngine struct {
	matcher FileIOCMatcher
	enabled bool
	mu      sync.RWMutex
}

func NewIOCEngine(matcher FileIOCMatcher) *IOCEngine {
	return &IOCEngine{
		matcher: matcher,
		enabled: true,
	}
}

func (m *IOCEngine) Enable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = true
}

func (m *IOCEngine) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = false
}

func (m *IOCEngine) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled
}

// EvaluateEvent returns the IOC alerts produced by a single event. An event
// that reports no usable hash produces no alert. The host ID comes from the
// event itself, the same way the Sigma engine does it.
func (m *IOCEngine) EvaluateEvent(ctx context.Context, event *pb.Event) []Alert {
	if !m.IsEnabled() || event == nil || m.matcher == nil {
		return nil
	}

	var alerts []Alert

	switch e := event.EventData.(type) {
	case *pb.Event_Process:
		p := e.Process
		if hash := pipeline.CanonicalSHA256(p.Hash); hash != "" {
			alerts = append(alerts, m.alertForEvent(hash, event)...)
		}

	case *pb.Event_Hash:
		h := e.Hash
		if sha256 := pipeline.CanonicalSHA256(h.Sha256); sha256 != "" {
			alerts = append(alerts, m.alertForEvent(sha256, event)...)
		}
	}

	return alerts
}

func (m *IOCEngine) alertForEvent(hash string, event *pb.Event) []Alert {
	ioc, ok := m.matcher.MatchFileHash(hash)
	if !ok {
		return nil
	}

	return []Alert{
		*buildIOCAlert(ioc, event, hash),
	}
}

func buildIOCAlert(ioc enrichment.IOC, event *pb.Event, hash string) *Alert {
	eventData := map[string]interface{}{
		"ioc_id":     ioc.IOCID,
		"ioc_type":   "file",
		"indicator":  hash,
		"sha256":     hash,
		"first_seen": ioc.FirstSeen,
		"last_seen":  ioc.LastSeen,
	}
	if p := event.GetProcess(); p != nil {
		if p.Path != "" {
			eventData["path"] = p.Path
			eventData["file_path"] = p.Path
		}
		if p.Name != "" {
			eventData["name"] = p.Name
		}
		if p.Pid > 0 {
			eventData["pid"] = p.Pid
		}
	} else if h := event.GetHash(); h != nil {
		if h.FilePath != "" {
			eventData["file_path"] = h.FilePath
			eventData["path"] = h.FilePath
		}
		if h.ProcessName != "" {
			eventData["process_name"] = h.ProcessName
		}
		if h.Pid > 0 {
			eventData["pid"] = h.Pid
		}
	}

	return &Alert{
		ID:              fmt.Sprintf("ioc_%s_%s_%d", ioc.IOCID, event.HostId, time.Now().UnixNano()),
		RuleID:          "threatfox/" + ioc.IOCID,
		RuleTitle:       fmt.Sprintf("Known malicious file hash (%s)", ioc.IndicatorType),
		Severity:        "high",
		Description:     fmt.Sprintf("The SHA-256 %s of a file observed on host %q matches indicator %s (%s), first seen by ThreatFox on %s.", hash, event.HostId, ioc.IOCID, ioc.IndicatorType, ioc.FirstSeen.Format("2006-01-02")),
		HostID:          event.HostId,
		EventID:         event.EventId,
		Timestamp:       time.Now(),
		EventData:       eventData,
		Category:        "file",
		Tags:            []string{"threat-intel", "ioc", "attack.execution", "attack.t1204.002"},
		FalsePositives:  nil,
		Status:          "new",
		Score:           80,
		DetectionMethod: "ioc",
		DetectionType:   "file_hash",
		Engine:          IOCEngineName,
		EngineVersion:   IOCEngineVersion,
		Source:          enrichment.SourceThreatFox,
		IOCType:         "file",
		IOCValue:        hash,
	}
}

// Make sure types are used even if a future caller only checks for presence.
var _ = context.Background
