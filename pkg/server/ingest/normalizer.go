// Package ingest is the single entry point of every event that reaches the
// server, whichever RPC carried it. An event is normalized once, here, and
// every later stage (pipeline, engines, storage) works on that same shape.
package ingest

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/pipeline"
)

const (
	// maxTimestampSkew is how far in the future an agent timestamp may lie
	// before the event is rejected as malformed. Agent clocks are never
	// perfect, but an event from the future would break every time window
	// of the pipeline.
	maxTimestampSkew = 5 * time.Minute

	// maxIDLength bounds the identifiers used as keys by the deduplicator
	// and the alert service, so a malformed agent cannot inflate them.
	maxEventIDLength = 256
	maxHostIDLength  = 128
)

// Validation warnings recorded in EnrichedData. They never remove the event:
// they tell which of its values must be ignored for matching.
const (
	warnInvalidSHA256 = "invalid_sha256"
	warnInvalidIP     = "invalid_ip"
)

// NormalizeEvent converts a wire event into the canonical normalized event.
// It is a pure function: no I/O, no clock of its own (receivedAt is given by
// the caller) and no invented data. Every field of the payload is copied.
//
// The returned error means the event is malformed (missing identity,
// missing payload, inconsistent type, impossible timestamp). Such an event
// must not be scored or matched, but the caller still stores it as sent.
func NormalizeEvent(event *pb.Event, receivedAt time.Time) (*pipeline.NormalizedEvent, error) {
	if event == nil {
		return nil, errors.New("nil event")
	}
	eventID := strings.TrimSpace(event.EventId)
	if eventID == "" {
		return nil, errors.New("event has no event_id")
	}
	if len(eventID) > maxEventIDLength {
		return nil, fmt.Errorf("event_id is %d characters long, the limit is %d", len(eventID), maxEventIDLength)
	}
	hostID := strings.TrimSpace(event.HostId)
	if hostID == "" {
		return nil, errors.New("event has no host_id")
	}
	if len(hostID) > maxHostIDLength {
		return nil, fmt.Errorf("host_id is %d characters long, the limit is %d", len(hostID), maxHostIDLength)
	}
	if event.Timestamp <= 0 {
		return nil, errors.New("event has no timestamp")
	}
	if receivedAt.IsZero() {
		return nil, errors.New("receivedAt must be set by the caller")
	}
	timestamp := time.Unix(event.Timestamp, 0).UTC()
	if timestamp.After(receivedAt.Add(maxTimestampSkew)) {
		return nil, fmt.Errorf("event timestamp %s is more than %s in the future",
			timestamp.Format(time.RFC3339), maxTimestampSkew)
	}

	normalized := &pipeline.NormalizedEvent{
		ID:           eventID,
		Timestamp:    timestamp,
		HostID:       hostID,
		EnrichedData: map[string]interface{}{},
	}

	// The payload decides the type: the event_type enum only repeats what
	// the oneof already says. The translation is explicit, never the name
	// of the enum value.
	switch data := event.EventData.(type) {
	case *pb.Event_Process:
		if data.Process == nil {
			return nil, errors.New("process event without a process payload")
		}
		normalized.Type = pipeline.EventTypeProcess
		normalized.Process = normalizeProcess(data.Process)
		if data.Process.Hash != "" && normalized.Process.Hash == "" {
			normalized.EnrichedData[warnInvalidSHA256] = true
		}

	case *pb.Event_Network:
		if data.Network == nil {
			return nil, errors.New("network event without a network payload")
		}
		normalized.Type = pipeline.EventTypeNetwork
		normalized.Network = normalizeNetwork(data.Network)
		proto := strings.ToLower(strings.TrimSpace(data.Network.Protocol))
		if proto != "dns" && proto != "url" && proto != "http" && proto != "https" {
			if !validAddress(data.Network.RemoteAddress, normalized.Network.DstAddr) ||
				!validAddress(data.Network.LocalAddress, normalized.Network.SrcAddr) {
				normalized.EnrichedData[warnInvalidIP] = true
			}
		}

	case *pb.Event_Resource:
		if data.Resource == nil {
			return nil, errors.New("resource event without a resource payload")
		}
		normalized.Type = pipeline.EventTypeResource
		normalized.Resource = &pipeline.ResourceInfo{
			PID:         int(data.Resource.Pid),
			ProcessName: data.Resource.ProcessName,
			CPUPercent:  data.Resource.CpuPercent,
			MemoryBytes: data.Resource.MemoryBytes,
			ThreadCount: int(data.Resource.ThreadCount),
			HandleCount: data.Resource.HandleCount,
		}

	case *pb.Event_Hash:
		if data.Hash == nil {
			return nil, errors.New("hash event without a hash payload")
		}
		normalized.Type = pipeline.EventTypeHash
		normalized.Hash = normalizeHash(data.Hash)
		if data.Hash.Sha256 != "" && normalized.Hash.SHA256 == "" {
			normalized.EnrichedData[warnInvalidSHA256] = true
		}

	case nil:
		return nil, fmt.Errorf("event has no payload (event_type %d)", event.EventType)

	default:
		// A payload this server does not know (a newer agent). It is not
		// guessed into one of the known shapes.
		return nil, fmt.Errorf("unsupported payload %T", event.EventData)
	}

	// event_type is redundant with the payload; when the agent set it, both
	// must agree, because a disagreement means the event is not what the
	// engines would assume.
	if declared := declaredType(event.EventType); declared != "" && declared != normalized.Type {
		return nil, fmt.Errorf("event_type %s does not match the %s payload", event.EventType, normalized.Type)
	}
	return normalized, nil
}

func declaredType(eventType pb.EventType) pipeline.EventType {
	switch eventType {
	case pb.EventType_EVENT_TYPE_PROCESS:
		return pipeline.EventTypeProcess
	case pb.EventType_EVENT_TYPE_NETWORK:
		return pipeline.EventTypeNetwork
	case pb.EventType_EVENT_TYPE_RESOURCE:
		return pipeline.EventTypeResource
	case pb.EventType_EVENT_TYPE_HASH:
		return pipeline.EventTypeHash
	case pb.EventType_EVENT_TYPE_UNSPECIFIED:
		return ""
	default:
		// A value from a newer protocol: the payload is what counts.
		return ""
	}
}

func normalizeProcess(p *pb.ProcessEvent) *pipeline.ProcessInfo {
	return &pipeline.ProcessInfo{
		PID:         int(p.Pid),
		PPID:        int(p.ParentPid),
		Name:        p.Name,
		Path:        p.Path,
		CommandLine: p.CommandLine,
		User:        p.User,
		ParentName:  p.ParentName,
		ParentPath:  parentPathOf(p),
		Hash:        pipeline.CanonicalSHA256(p.Hash),
		SessionID:   int(p.SessionId),
	}
}

// parentPathOf returns the parent image path. Agents that predate the
// parent_path field report the path in parent_name when they could read it
// and a bare executable name otherwise; a value with a path separator is a
// path, anything else is a name and is not presented as a path.
func parentPathOf(p *pb.ProcessEvent) string {
	if path := strings.TrimSpace(p.ParentPath); path != "" {
		return path
	}
	if strings.ContainsAny(p.ParentName, `/\`) {
		return p.ParentName
	}
	return ""
}

func normalizeNetwork(n *pb.NetworkEvent) *pipeline.NetworkInfo {
	info := &pipeline.NetworkInfo{
		Protocol:    n.Protocol,
		SrcIP:       n.LocalAddress,
		DstIP:       n.RemoteAddress,
		SrcPort:     int(n.LocalPort),
		DstPort:     int(n.RemotePort),
		State:       n.State,
		ProcessName: n.ProcessName,
		PID:         int(n.Pid),
	}
	// An address that does not parse stays invalid: it can never equal a
	// real address in a comparison.
	info.SrcAddr, _ = pipeline.ParseAddr(n.LocalAddress)
	info.DstAddr, _ = pipeline.ParseAddr(n.RemoteAddress)
	return info
}

// validAddress reports whether a reported address is usable for matching.
// An empty address is simply absent (not an error); a non-empty value that
// is not an IP address is a warning.
func validAddress(reported string, parsed netip.Addr) bool {
	return strings.TrimSpace(reported) == "" || parsed.IsValid()
}

func normalizeHash(h *pb.HashEvent) *pipeline.HashInfo {
	return &pipeline.HashInfo{
		FilePath:    h.FilePath,
		SHA256:      pipeline.CanonicalSHA256(h.Sha256),
		SHA1:        pipeline.CanonicalHex(h.Sha1, 20),
		MD5:         pipeline.CanonicalHex(h.Md5, 16),
		FileSize:    h.FileSize,
		ProcessName: h.ProcessName,
		PID:         int(h.Pid),
	}
}
