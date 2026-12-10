package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/agent/scanner"
	"sentinel/pkg/agent/sysmgmt"
	"sentinel/pkg/agent/trust"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

var (
	eventSequence   atomic.Uint64
	agentEventsChan atomic.Pointer[chan *pb.Event]
)

// eventID returns a unique event identifier. The nanosecond timestamp plus a
// per-process sequence is unique within an agent, and the agent ID in the
// event makes it unique across the fleet.
func eventID(kind string) string {
	return fmt.Sprintf("%s-%d-%d", kind, time.Now().UnixNano(), eventSequence.Add(1))
}

// buildEvent converts an item produced by a collector into the wire format.
// It returns false for anything the agent does not know how to report.
func buildEvent(hostID string, item interface{}) (*pb.Event, bool) {
	now := time.Now().Unix()

	switch d := item.(type) {
	case *collectors.ProcessData:
		return &pb.Event{
			EventId:   eventID("proc"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_PROCESS,
			Timestamp: now,
			EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
				Pid:         int32(d.ID),
				Name:        d.Name,
				Path:        d.Path,
				CommandLine: d.CommandLine,
				ParentName:  d.ParentName,
				ParentPath:  d.ParentPath,
				ParentPid:   int32(d.ParentID),
				User:        d.Username,
				Timestamp:   now,
				Hash:        d.Hash,
				SessionId:   int32(d.SessionID),
			}},
		}, true

	case *collectors.NetworkData:
		// The image path is preferred over the bare executable name: it is
		// what detection rules match on, and the name is part of it.
		process := d.ProcessPath
		if process == "" {
			process = d.ProcessName
		}
		return &pb.Event{
			EventId:   eventID("net"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_NETWORK,
			Timestamp: now,
			EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
				Protocol:      d.Protocol,
				LocalAddress:  d.LocalAddress,
				LocalPort:     int32(d.LocalPort),
				RemoteAddress: d.RemoteAddress,
				RemotePort:    int32(d.RemotePort),
				State:         d.State,
				Pid:           int32(d.PID),
				ProcessName:   process,
				Timestamp:     now,
			}},
		}, true
	case *collectors.HashData:
		return &pb.Event{
			EventId:   eventID("hash"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_HASH,
			Timestamp: now,
			EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
				FilePath:  d.FilePath,
				Sha256:    d.SHA256,
				FileSize:  d.FileSize,
				Timestamp: d.Timestamp,
			}},
		}, true
	case *collectors.DNSQueryData:
		proc := d.ProcessPath
		if proc == "" {
			proc = d.ProcessName
		}
		return &pb.Event{
			EventId:   eventID("dns"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_NETWORK,
			Timestamp: now,
			EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
				Protocol:      "dns",
				RemoteAddress: d.QueryName,
				State:         "QUERY",
				Pid:           int32(d.PID),
				ProcessName:   proc,
				Timestamp:     d.Timestamp,
			}},
		}, true
	case *collectors.RegistryData:
		details := strings.ReplaceAll(d.Details, "|", " ")
		if len(details) > 256 {
			details = details[:256]
		}
		return &pb.Event{
			EventId:   eventID("reg"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_HASH,
			Timestamp: now,
			EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
				FilePath:    d.TargetObject,
				ProcessName: fmt.Sprintf("reg:%s|%s|%s", d.Operation, d.Severity, details),
				Pid:         int32(d.PID),
				Timestamp:   d.Timestamp,
			}},
		}, true
	case *collectors.FIMEventData:
		oldShort := d.OldSHA256
		if len(oldShort) > 12 {
			oldShort = oldShort[:12]
		}
		procField := fmt.Sprintf("fim:%s|%s|%s", d.Operation, d.Severity, oldShort)
		if d.Operation != "deleted" {
			if trustCtx := trust.EvaluateFIMContext(d.FilePath); trustCtx != nil {
				if raw, err := json.Marshal(trustCtx); err == nil {
					procField += "|" + string(raw)
				}
			}
		}
		return &pb.Event{
			EventId:   eventID("fim"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_HASH,
			Timestamp: now,
			EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
				FilePath:    d.FilePath,
				Sha256:      d.NewSHA256,
				FileSize:    d.FileSize,
				ProcessName: procField,
				Timestamp:   d.Timestamp,
			}},
		}, true

	case *collectors.CanaryHitData:
		meta := lookupExeMeta(d.ProcessPath)
		score, sev, reasons := common.ComputeCompositeRiskScore(common.BehaviorSignals{
			CanaryHit:         true,
			FirstSeenUnsigned: d.ProcessPath != "" && !meta.signedValid,
			UserOrTempPath:    isUserOrTempExecPath(d.ProcessPath),
		})
		payload := common.BehaviorPayload{
			Kind:          common.BehaviorCanaryHit,
			PID:           d.PID,
			ProcessName:   d.ProcessName,
			ProcessPath:   d.ProcessPath,
			SHA256:        meta.sha256,
			SignedValid:   meta.signedValid,
			Signer:        meta.signer,
			RiskScore:     score,
			Severity:      sev,
			FilesAffected: 1,
			DirsAffected:  1,
			SamplePaths:   []string{d.FilePath},
			Reasons:       reasons,
			Timestamp:     d.Timestamp,
		}
		if d.PID > 0 {
			payload.AutoSuspended = maybeLocalSuspend(payload, collectors.ProcessEntry{ProcessID: d.PID, Name: d.ProcessName, ExePath: d.ProcessPath})
		}
		globalState.AddDetection(LocalDetection{
			Severity:    sev,
			Source:      "behavior",
			RuleID:      "behavior/canary_hit",
			Title:       "Archivo canario alterado (posible ransomware)",
			Description: fmt.Sprintf("Canario %s (%s) alterado por %s (PID %d)", d.FilePath, d.Operation, d.ProcessName, d.PID),
			FilePath:    d.FilePath,
			SHA256:      meta.sha256,
			ProcessName: d.ProcessName,
			PID:         fmt.Sprintf("%d", d.PID),
		})
		encoded, err := common.EncodeBehaviorPayload(payload)
		if err != nil {
			return nil, false
		}
		return &pb.Event{
			EventId:   eventID("beh"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_HASH,
			Timestamp: now,
			EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
				FilePath:    d.FilePath,
				Sha256:      meta.sha256,
				ProcessName: encoded,
				Pid:         int32(d.PID),
				Timestamp:   d.Timestamp,
			}},
		}, true

	case *collectors.RansomwareBurstData:
		meta := lookupExeMeta(d.ProcessPath)
		kind := common.BehaviorKind(d.Kind)
		if kind == "" {
			kind = common.BehaviorEntropyBurst
		}
		score, sev, reasons := common.ComputeCompositeRiskScore(common.BehaviorSignals{
			EntropyBurst:       kind == common.BehaviorEntropyBurst,
			DirsAffected:       d.DirsAffected,
			MassRename:         kind == common.BehaviorMassRename,
			RansomNoteMultiDir: kind == common.BehaviorRansomNote,
			FirstSeenUnsigned:  d.ProcessPath != "" && !meta.signedValid,
			UserOrTempPath:     isUserOrTempExecPath(d.ProcessPath),
		})
		payload := common.BehaviorPayload{
			Kind:            kind,
			PID:             d.PID,
			ProcessName:     d.ProcessName,
			ProcessPath:     d.ProcessPath,
			SHA256:          meta.sha256,
			SignedValid:     meta.signedValid,
			Signer:          meta.signer,
			RiskScore:       score,
			Severity:        sev,
			FilesAffected:   d.FilesAffected,
			DirsAffected:    d.DirsAffected,
			AvgEntropyDelta: d.AvgEntropyDelta,
			SamplePaths:     d.SamplePaths,
			Reasons:         reasons,
			Timestamp:       d.Timestamp,
		}
		if d.PID > 0 {
			payload.AutoSuspended = maybeLocalSuspend(payload, collectors.ProcessEntry{ProcessID: d.PID, Name: d.ProcessName, ExePath: d.ProcessPath})
		}
		globalState.AddDetection(LocalDetection{
			Severity:    sev,
			Source:      "behavior",
			RuleID:      "behavior/" + string(kind),
			Title:       "Ráfaga de cifrado/renombrado masivo detectada",
			Description: fmt.Sprintf("%s: %d archivos en %d carpetas (ΔH=%.2f)", d.Kind, d.FilesAffected, d.DirsAffected, d.AvgEntropyDelta),
			FilePath:    d.ProcessPath,
			SHA256:      meta.sha256,
			ProcessName: d.ProcessName,
			PID:         fmt.Sprintf("%d", d.PID),
		})
		encoded, err := common.EncodeBehaviorPayload(payload)
		if err != nil {
			return nil, false
		}
		return &pb.Event{
			EventId:   eventID("beh"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_HASH,
			Timestamp: now,
			EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
				FilePath:    d.ProcessPath,
				Sha256:      meta.sha256,
				ProcessName: encoded,
				Pid:         int32(d.PID),
				Timestamp:   d.Timestamp,
			}},
		}, true
	}

	return nil, false
}

// isControlledAgentChild reports whether a process creation event is a
// legitimate administrative command currently or recently launched by this agent.
func isControlledAgentChild(d *collectors.ProcessData) bool {
	if d == nil || d.ParentID != os.Getpid() {
		return false
	}
	return sysmgmt.IsControlledProcess(d.Path, d.Name, d.CommandLine)
}

// runCollectors feeds the event buffer for the whole life of the agent.
// Collectors keep running while the server is unreachable, so nothing that
// happens on the endpoint is missed during an outage.
func runCollectors(ctx context.Context, hostID string, buffer chan *pb.Event) {
	agentEventsChan.Store(&buffer)
	items := make(chan interface{}, 1024)

	processes := collectors.NewProcessCollector()
	connections := collectors.NewNetworkCollector()
	connections.SetProcessLookup(processes)
	files := collectors.NewFileWatcher()
	winlog := collectors.NewWinlogCollector(stateDirectory())
	fim := collectors.NewFIMCollector(nil)
	behMon := getBehaviorMonitor()
	canaries := collectors.NewCanaryCollector(hostID, nil, behMon.RecentHighWritePIDs)
	entropyMon := collectors.NewRansomwareEntropyMonitor(nil, behMon.RecentHighWritePIDs)

	go processes.Start(ctx, items)
	go connections.Start(ctx, items)
	go files.Start(ctx, items)
	go winlog.Start(ctx, items)
	go fim.Start(ctx, items)
	go canaries.Start(ctx, items)
	go entropyMon.Start(ctx, items)

	pumpEvents(ctx, items, hostID, buffer)
}

func scanAndEmitYARA(ctx context.Context, hostID, filePath, sha string, size int64, pid int32, buffer chan *pb.Event) {
	matches := scanFileWithYARA(ctx, filePath, sha)
	if len(matches) == 0 {
		return
	}
	recordAndPublishYARA(hostID, filePath, sha, size, pid, matches, buffer)
}

func recordAndPublishYARA(hostID, filePath, sha string, size int64, pid int32, matches []scanner.Match, buffer chan *pb.Event) []LocalDetection {
	if sha == "" {
		sha = computeFileSHA256(filePath)
	}
	if size == 0 {
		if info, err := os.Stat(filePath); err == nil {
			size = info.Size()
		}
	}
	if hostID == "" {
		hostID = globalState.HostID()
	}
	if buffer == nil {
		if ptr := agentEventsChan.Load(); ptr != nil {
			buffer = *ptr
		}
	}
	dets := recordYARAMatches(filePath, sha, pid, matches)
	for i, m := range matches {
		sev := yaraMatchSeverity(m)
		threat := m.Meta["threat_name"]
		if threat == "" {
			threat = m.Rule
		}
		if entry := m.Meta["archive_entry"]; entry != "" {
			threat = fmt.Sprintf("%s (%s)", threat, entry)
		}
		if i < len(dets) {
			log.Printf("YARA MATCH [%s] rule=%s file=%s", sev, m.Rule, filePath)
		}
		if buffer != nil && hostID != "" {
			ev := &pb.Event{
				EventId:   eventID("yara"),
				HostId:    hostID,
				EventType: pb.EventType_EVENT_TYPE_HASH,
				Timestamp: time.Now().Unix(),
				EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
					FilePath:    filePath,
					Sha256:      sha,
					FileSize:    size,
					ProcessName: fmt.Sprintf("yara:%s|%s|%s", m.Rule, sev, threat),
					Pid:         pid,
					Timestamp:   time.Now().Unix(),
				}},
			}
			select {
			case buffer <- ev:
			default:
			}
		}
	}

	// Offline fallback: when genuinely disconnected from the server (after the
	// initial 15s startup connection window) and auto-quarantine policy is
	// active, contain non-system YARA hits locally right away.
	snap := globalState.Snapshot()
	if !snap.Connected && time.Since(agentStartedAt) > 15*time.Second && snap.PreventionMode != "detect_only" && filePath != "" && !isProtectedOfflineAutoPath(filePath) && !isAllowlistedLocally(filePath, sha) {
		res := quarantineFileWithMeta(filePath, "Auto-cuarentena local (modo offline) por firma YARA", "")
		if res.Success {
			log.Printf("OFFLINE AUTO-QUARANTINE: %s", filePath)
		}
	}
	return dets
}

func isProtectedOfflineAutoPath(filePath string) bool {
	winNorm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), "/", `\`))
	for _, p := range []string{`c:\windows\`, `c:\program files\`, `c:\program files (x86)\`, `c:\programdata\sentinel\`} {
		if strings.HasPrefix(winNorm, p) {
			return true
		}
	}
	unixNorm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(filePath)))
	for _, p := range []string{"/bin/", "/sbin/", "/usr/", "/lib/", "/lib64/", "/boot/", "/etc/", "/opt/sentinel/", "/var/lib/sentinel/"} {
		if strings.HasPrefix(unixNorm, p) {
			return true
		}
	}
	return false
}

func isAllowlistedLocally(filePath, sha string) bool {
	for _, entry := range loadAllowlistEntries() {
		if strings.EqualFold(entry, filePath) || (sha != "" && strings.EqualFold(entry, sha)) {
			return true
		}
	}
	return false
}

// pumpEvents converts what the collectors produce into events and queues
// them. When the buffer is full - the server is unreachable and the backlog
// has reached its limit - the oldest event is discarded to keep memory
// bounded, and the loss is logged.
func pumpEvents(ctx context.Context, items <-chan interface{}, hostID string, buffer chan *pb.Event) {
	var dropped int64
	for {
		select {
		case <-ctx.Done():
			return
		case item, ok := <-items:
			if !ok {
				return
			}
			if proc, ok := item.(*collectors.ProcessData); ok && isControlledAgentChild(proc) {
				continue
			}
			event, ok := buildEvent(hostID, item)
			if !ok {
				continue
			}
			switch d := item.(type) {
			case *collectors.HashData:
				go scanAndEmitYARA(ctx, hostID, d.FilePath, d.SHA256, d.FileSize, 0, buffer)
			case *collectors.FIMEventData:
				if (d.Operation == "created" || d.Operation == "modified") && d.NewSHA256 != "" {
					go scanAndEmitYARA(ctx, hostID, d.FilePath, d.NewSHA256, d.FileSize, 0, buffer)
				}
			case *collectors.ProcessData:
				if d.Path != "" {
					go scanAndEmitYARA(ctx, hostID, d.Path, d.Hash, 0, int32(d.ID), buffer)
				}
			}
			select {
			case buffer <- event:
			default:
				// This goroutine is the only producer, so after making room
				// the send below cannot block.
				select {
				case <-buffer:
				default:
				}
				buffer <- event
				dropped++
				if dropped == 1 || dropped%500 == 0 {
					log.Printf("event buffer full: %d events dropped so far (is the server reachable?)", dropped)
				}
			}
		}
	}
}
