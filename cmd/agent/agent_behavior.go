package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/agent/sysmgmt"
	"sentinel/pkg/agent/trust"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

var (
	sharedBehaviorOnce     sync.Once
	sharedBehaviorMon      *collectors.BehaviorMonitor
	snapshotProcessesLight = collectors.SnapshotProcessesLight

	sigCacheMu sync.Mutex
	sigCache   = make(map[string]cachedExeMeta)
)

type cachedExeMeta struct {
	sha256        string
	signedValid   bool
	catalogSigned bool
	signer        string
	productName   string
	fileVersion   string
	checkedAt     time.Time
}

var defaultBehaviorAllowlist = []string{
	"tiworker.exe",
	"trustedinstaller.exe",
	"aggregatorhost.exe",
	"containerd-shim-runc-v2",
	"dockerd",
	"link.exe",
	"mstsc.exe",
}

func getBehaviorMonitor() *collectors.BehaviorMonitor {
	sharedBehaviorOnce.Do(func() {
		allowed := append(append([]string(nil), defaultBehaviorAllowlist...), loadAllowlistEntries()...)
		sharedBehaviorMon = collectors.NewBehaviorMonitor(collectors.DefaultBehaviorThresholds(), allowed)
	})
	return sharedBehaviorMon
}

// startBehaviorContainmentLoop periodically samples per-process disk write,
// CPU time, and outbound network rates against rolling baselines, respects
// active maintenance windows ("preavisos"), and emits host resource telemetry
// for server UEBA learning.
func startBehaviorContainmentLoop(ctx context.Context) {
	monitor := getBehaviorMonitor()
	numCPU := runtime.NumCPU()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	resourceTicker := time.NewTicker(30 * time.Second)
	defer resourceTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-resourceTicker.C:
			emitHostResourceSample()
		case now := <-ticker.C:
			if globalState.IsProtectionPaused() {
				continue
			}
			procs, err := snapshotProcessesLight()
			if err != nil {
				continue
			}
			activePIDs := make(map[uint32]struct{}, len(procs))
			for _, p := range procs {
				activePIDs[p.ProcessID] = struct{}{}
				if p.ProcessID < minUserPID || p.ProcessID == uint32(os.Getpid()) || isProtectedProcess(p) {
					continue
				}
				if readBytes, written, ok := collectors.ReadProcessIOBytes(p.ProcessID); ok {
					if anomaly := monitor.RecordDiskBytes(p.ProcessID, p.Name, p.ExePath, written, now); anomaly != nil {
						handleProcessResourceAnomaly(anomaly, p, now)
					}
					if anomaly := monitor.RecordDiskReadBytes(p.ProcessID, p.Name, p.ExePath, readBytes, now); anomaly != nil {
						handleProcessResourceAnomaly(anomaly, p, now)
					}
				}
				if cpuNS, ok := collectors.ReadProcessCPUTimeNS(p.ProcessID); ok {
					if anomaly := monitor.RecordProcessCPUTime(p.ProcessID, p.Name, p.ExePath, cpuNS, numCPU, now); anomaly != nil {
						handleProcessResourceAnomaly(anomaly, p, now)
					}
				}
				if netOut, ok := collectors.ReadProcessNetOutBytes(p.ProcessID); ok {
					if anomaly := monitor.RecordNetOutBytes(p.ProcessID, p.Name, p.ExePath, netOut, now); anomaly != nil {
						handleProcessResourceAnomaly(anomaly, p, now)
					}
				}
			}
			monitor.PruneActivePIDs(activePIDs)
		}
	}
}

func emitHostResourceSample() {
	hostID := globalState.HostID()
	if hostID == "" {
		return
	}
	ptr := agentEventsChan.Load()
	if ptr == nil || *ptr == nil {
		return
	}
	qm := sysmgmt.CollectQuickMetrics()
	ev := &pb.Event{
		EventId:   eventID("res"),
		HostId:    hostID,
		EventType: pb.EventType_EVENT_TYPE_RESOURCE,
		Timestamp: time.Now().Unix(),
		EventData: &pb.Event_Resource{Resource: &pb.ResourceEvent{
			Pid:         int32(os.Getpid()),
			ProcessName: "host_summary",
			CpuPercent:  qm.CPUPercent,
			MemoryBytes: int64(qm.MemUsedMB) << 20,
			Timestamp:   time.Now().Unix(),
			ThreadCount: int32(qm.ProcessCount),
		}},
	}
	select {
	case *ptr <- ev:
	default:
	}
}

func handleProcessResourceAnomaly(anomaly *collectors.BehaviorAnomaly, p collectors.ProcessEntry, now time.Time) {
	meta := lookupExeMeta(p.ExePath)
	hostID := globalState.HostID()

	var cpuPct, diskMBps float64
	switch anomaly.Kind {
	case collectors.AnomalyCPUHigh:
		cpuPct = anomaly.RateBps
	case collectors.AnomalyDiskWrite, collectors.AnomalyDiskRead:
		diskMBps = anomaly.RateBps / (1 << 20)
	}

	if mw, ok := matchActiveMaintenanceWindow(common.WindowMatchInput{
		HostID:      hostID,
		ProcessPath: p.ExePath,
		SHA256:      meta.sha256,
		Signer:      meta.signer,
		SignedValid: meta.signedValid,
		CPUPercent:  cpuPct,
		DiskMBps:    diskMBps,
		Now:         now,
	}); ok {
		log.Printf("BEHAVIOR EXONERATED by preaviso %q (%s): %s pid=%d (%s)", mw.Name, mw.ID, anomaly.Kind, anomaly.PID, anomaly.ProcessName)
		return
	}

	signals := common.BehaviorSignals{
		SustainedCPUAnomaly: anomaly.Kind == collectors.AnomalyCPUHigh,
		DiskWriteAnomaly:    anomaly.Kind == collectors.AnomalyDiskWrite,
		DiskReadAnomaly:     anomaly.Kind == collectors.AnomalyDiskRead,
		PrecedingNetExfil:   anomaly.Kind == collectors.AnomalyNetOut,
		FirstSeenUnsigned:   p.ExePath != "" && !meta.signedValid,
		UserOrTempPath:      isUserOrTempExecPath(p.ExePath),
	}
	score, sev, reasons := common.ComputeCompositeRiskScore(signals)

	var kind common.BehaviorKind
	var ruleID, title, desc string
	switch anomaly.Kind {
	case collectors.AnomalyCPUHigh:
		kind = common.BehaviorCPUAnomaly
		ruleID = "behavior/cpu-anomaly"
		title = "Consumo sostenido anómalo de CPU"
		desc = fmt.Sprintf("CPU sostenida inusual: %.1f%% (baseline %.1f%%)", anomaly.RateBps, anomaly.BaselineBps)
	case collectors.AnomalyNetOut:
		kind = common.BehaviorNetExfilAnomaly
		ruleID = "behavior/net-exfil-anomaly"
		title = "Anomalía de tráfico saliente"
		desc = fmt.Sprintf("Tráfico saliente inusual: %.1f MB/s (baseline %.1f MB/s)", anomaly.RateBps/(1<<20), anomaly.BaselineBps/(1<<20))
	case collectors.AnomalyDiskRead:
		kind = common.BehaviorDiskReadAnomaly
		ruleID = "behavior/disk-read-anomaly"
		title = "Anomalía de lectura en disco"
		desc = fmt.Sprintf("Tasa de lectura inusual: %.1f MB/s (baseline %.1f MB/s)", anomaly.RateBps/(1<<20), anomaly.BaselineBps/(1<<20))
	default:
		kind = common.BehaviorDiskAnomaly
		ruleID = "behavior/disk-write-anomaly"
		title = "Anomalía de escritura en disco"
		desc = fmt.Sprintf("Tasa de escritura inusual: %.1f MB/s (baseline %.1f MB/s)", anomaly.RateBps/(1<<20), anomaly.BaselineBps/(1<<20))
	}

	log.Printf("BEHAVIOR ANOMALY: %s pid=%d (%s) score=%d sev=%s", anomaly.Kind, anomaly.PID, anomaly.ProcessName, score, sev)

	payload := common.BehaviorPayload{
		Kind:          kind,
		PID:           anomaly.PID,
		PIDAttributed: anomaly.PID > 0,
		ProcessName:   anomaly.ProcessName,
		ProcessPath:   p.ExePath,
		SHA256:        meta.sha256,
		SignedValid:   meta.signedValid,
		Signer:        meta.signer,
		RiskScore:     score,
		Severity:      sev,
		RateValue:     anomaly.RateBps,
		BaselineValue: anomaly.BaselineBps,
		Reasons:       reasons,
		Timestamp:     now.Unix(),
	}

	autoSuspended := maybeLocalSuspend(payload, p)
	payload.AutoSuspended = autoSuspended

	globalState.AddDetection(LocalDetection{
		Severity:    sev,
		Source:      "behavior",
		RuleID:      ruleID,
		Title:       title,
		Description: desc,
		FilePath:    p.ExePath,
		SHA256:      meta.sha256,
		ProcessName: anomaly.ProcessName,
		PID:         strconv.FormatUint(uint64(anomaly.PID), 10),
	})

	emitBehaviorPayload(hostID, payload)
}

func maybeLocalSuspend(payload common.BehaviorPayload, p collectors.ProcessEntry) bool {
	if payload.PID < minUserPID || payload.PID == uint32(os.Getpid()) {
		return false
	}
	snap := globalState.Snapshot()
	if snap.PreventionMode == "detect_only" {
		return false
	}
	if payload.RiskScore < 85 && payload.Kind != common.BehaviorCanaryHit {
		return false
	}
	if p.ProcessID != 0 && isProtectedProcess(p) {
		return false
	}
	if isAllowlistedLocally(payload.ProcessPath, payload.SHA256) {
		return false
	}
	res := suspendTree(ActionParameters{
		TargetID: strconv.FormatUint(uint64(payload.PID), 10),
		NotAfter: payload.Timestamp + 60,
	})
	if res.Success {
		log.Printf("LOCAL AUTO-SUSPEND: pid=%d (%s) reason=%s score=%d", payload.PID, payload.ProcessName, payload.Kind, payload.RiskScore)
		return true
	}
	return false
}

func emitBehaviorPayload(hostID string, payload common.BehaviorPayload) {
	if hostID == "" {
		hostID = globalState.HostID()
	}
	if hostID == "" {
		return
	}
	encoded, err := common.EncodeBehaviorPayload(payload)
	if err != nil {
		return
	}
	ptr := agentEventsChan.Load()
	if ptr == nil || *ptr == nil {
		return
	}
	ev := &pb.Event{
		EventId:   eventID("beh"),
		HostId:    hostID,
		EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: payload.Timestamp,
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    payload.ProcessPath,
			Sha256:      payload.SHA256,
			ProcessName: encoded,
			Pid:         int32(payload.PID),
			Timestamp:   payload.Timestamp,
		}},
	}
	select {
	case *ptr <- ev:
	default:
	}
}

func lookupExeMeta(exePath string) cachedExeMeta {
	if strings.TrimSpace(exePath) == "" {
		return cachedExeMeta{}
	}
	key := strings.ToLower(exePath)
	sigCacheMu.Lock()
	if c, ok := sigCache[key]; ok && time.Since(c.checkedAt) < 10*time.Minute {
		sigCacheMu.Unlock()
		return c
	}
	sigCacheMu.Unlock()

	sha := computeFileSHA256(exePath)
	sig := trust.VerifyFileSignature(exePath)
	meta := cachedExeMeta{
		sha256:        sha,
		signedValid:   sig.Valid,
		catalogSigned: sig.CatalogSigned,
		signer:        sig.Publisher,
		productName:   sig.ProductName,
		fileVersion:   sig.FileVersion,
		checkedAt:     time.Now(),
	}
	sigCacheMu.Lock()
	if len(sigCache) > 2048 {
		sigCache = make(map[string]cachedExeMeta)
	}
	sigCache[key] = meta
	sigCacheMu.Unlock()
	return meta
}

func isUserOrTempExecPath(exePath string) bool {
	lower := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(exePath), `\`, "/"))
	for _, marker := range []string{"/temp/", "/tmp/", "/appdata/", "/downloads/", "/users/public/", "/dev/shm/", "/var/tmp/"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func loadAllowlistEntries() []string {
	data, err := os.ReadFile(filepath.Join(stateDirectory(), "allowlist", "allowlist.txt"))
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
