package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sentinel/pkg/agent/appcontrol"
	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/agent/posture"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

var (
	appControlMu       sync.RWMutex
	appControlEng      *appcontrol.Engine
	appCtlDedupMu      sync.Mutex
	appCtlDedupSeen    = make(map[string]time.Time)
	appCtlNotifyActive atomic.Bool
)

const appCtlDedupWindow = 15 * time.Second

func shouldEmitAppControlEvent(procName, filePath, category string, now time.Time) bool {
	key := procName + "|" + filePath + "|" + category
	appCtlDedupMu.Lock()
	defer appCtlDedupMu.Unlock()
	if last, ok := appCtlDedupSeen[key]; ok && now.Sub(last) < appCtlDedupWindow {
		return false
	}
	appCtlDedupSeen[key] = now
	if len(appCtlDedupSeen) > 512 {
		cutoff := now.Add(-appCtlDedupWindow)
		for k, ts := range appCtlDedupSeen {
			if ts.Before(cutoff) {
				delete(appCtlDedupSeen, k)
			}
		}
	}
	return true
}

func initLocalAppControl() {
	eng := appcontrol.NewEngine(stateDirectory(), uint32(os.Getpid()))
	_ = eng.LoadPersisted()
	appControlMu.Lock()
	appControlEng = eng
	appControlMu.Unlock()
	p := eng.GetPolicy()
	if p.Mode != common.AppControlModeOff {
		log.Printf("appcontrol: restored active policy mode=%s version=%d", p.Mode, p.Version)
	}
}

func getAppControlEngine() *appcontrol.Engine {
	appControlMu.RLock()
	defer appControlMu.RUnlock()
	return appControlEng
}

type appControlInstallSnapshot struct {
	startedAt  time.Time
	beforeDirs []string
	captureNew bool
}

func beginAuthorizedAppControlInstall(captureNew bool) appControlInstallSnapshot {
	snap := appControlInstallSnapshot{
		startedAt:  time.Now(),
		captureNew: captureNew,
	}
	eng := getAppControlEngine()
	if eng == nil {
		return snap
	}
	eng.BeginAuthorizedInstall()
	if captureNew && eng.GetPolicy().Mode != common.AppControlModeOff {
		snap.beforeDirs = posture.CollectInventoryInstallDirs(posture.CollectInventory())
	}
	return snap
}

func endAuthorizedAppControlInstall(snap appControlInstallSnapshot) {
	eng := getAppControlEngine()
	if eng == nil {
		return
	}
	defer eng.EndAuthorizedInstall()
	if eng.GetPolicy().Mode == common.AppControlModeOff {
		return
	}
	if snap.captureNew {
		capturePostInstallAppControlDelta(eng, snap)
	}
	refreshBaselineAfterAuthorizedUpdate()
}

func capturePostInstallAppControlDelta(eng *appcontrol.Engine, snap appControlInstallSnapshot) {
	afterDirs := posture.CollectInventoryInstallDirs(posture.CollectInventory())
	candidates := appcontrol.CapturePostInstallDelta(
		globalState.HostID(),
		runtime.GOOS,
		snap.beforeDirs,
		afterDirs,
		snap.startedAt,
		500,
		resolveAppControlSig,
	)
	if len(candidates) == 0 {
		return
	}
	existing := make(map[string]string)
	for _, e := range eng.GetPolicy().BaselineEntries {
		existing[e.Path] = e.SHA256
	}
	var changed []common.AppControlBaselineEntry
	for _, entry := range candidates {
		if prevSHA, ok := existing[entry.Path]; !ok || prevSHA != entry.SHA256 {
			changed = append(changed, entry)
		}
	}
	if len(changed) == 0 {
		return
	}
	eng.MergeBaseline(changed)
	mode := eng.GetPolicy().Mode
	now := time.Now().Unix()
	for _, entry := range changed {
		emitAppControlEvent(common.AppControlEventPayload{
			EventID:     eventID("appctl"),
			HostID:      globalState.HostID(),
			Action:      "hash_updated",
			Category:    "managed_deploy",
			Reason:      "ejecutable legitimizado automáticamente tras despliegue autorizado por Sentinel",
			ProcessName: entry.Name,
			FilePath:    entry.Path,
			SHA256:      entry.SHA256,
			OldSHA256:   existing[entry.Path],
			SignedValid: entry.SignedValid,
			Signer:      entry.Signer,
			PolicyMode:  mode,
			Timestamp:   now,
		})
	}
	log.Printf("appcontrol: post-install delta legitimized %d new/updated executable(s)", len(changed))
}

func resolveAppControlSig(path string) (string, bool, string) {
	if runtime.GOOS == "windows" {
		meta := lookupExeMeta(path)
		return meta.sha256, meta.signedValid || meta.catalogSigned, meta.signer
	}
	return computeFileSHA256(path), false, ""
}

func refreshBaselineAfterAuthorizedUpdate() {
	eng := getAppControlEngine()
	if eng == nil {
		return
	}
	evs := eng.RefreshModifiedBaselinePaths(globalState.HostID(), resolveAppControlSig)
	for _, ev := range evs {
		ev.EventID = eventID("appctl")
		emitAppControlEvent(ev)
	}
}

func captureAndApplyLocalBaseline(extraDirs []string) actionResult {
	eng := getAppControlEngine()
	if eng == nil {
		initLocalAppControl()
		eng = getAppControlEngine()
	}
	if eng == nil {
		return actionFail("application control engine unavailable")
	}
	var running []appcontrol.ProcessCandidate
	if procs, err := snapshotProcessesLight(); err == nil {
		for _, p := range procs {
			if p.ExePath != "" {
				running = append(running, appcontrol.ProcessCandidate{
					PID:         p.ProcessID,
					ProcessName: p.Name,
					FilePath:    p.ExePath,
					OS:          runtime.GOOS,
				})
			}
		}
	}
	inv := posture.CollectInventory()
	invDirs := posture.CollectInventoryInstallDirs(inv)
	invPubs := posture.CollectInventoryPublishers(inv)
	allDirs := make([]string, 0, len(extraDirs)+len(invDirs))
	allDirs = append(allDirs, extraDirs...)
	allDirs = append(allDirs, invDirs...)

	report := appcontrol.CaptureBaseline(globalState.HostID(), runtime.GOOS, running, allDirs, 3000, resolveAppControlSig)
	report.InventoryAppsCount = len(inv)
	report.InventoryDirs = invDirs
	report.InventoryPublishers = invPubs
	eng.MergeBaseline(report.Entries)
	raw, err := json.Marshal(report)
	if err != nil {
		return actionFail("baseline encode failed: %v", err)
	}
	log.Printf("appcontrol: baseline captured inventory=%d dirs=%d running=%d installed=%d unique_hashes=%d",
		report.InventoryAppsCount, len(invDirs), report.TotalRunning, report.TotalInstalled, report.TotalUniqueHashes)
	return actionResult{Success: true, Message: string(raw)}
}

func applyAppControlSync(payload *common.AppControlSyncPayload) actionResult {
	if payload == nil {
		return actionFail("missing appcontrol_sync payload")
	}
	eng := getAppControlEngine()
	if eng == nil {
		initLocalAppControl()
		eng = getAppControlEngine()
	}
	if eng == nil {
		return actionFail("application control engine unavailable")
	}
	if err := eng.SetPolicy(payload.Policy); err != nil {
		return actionFail("failed saving appcontrol policy: %v", err)
	}
	log.Printf("appcontrol: policy synced mode=%s version=%d", payload.Policy.Mode, payload.Policy.Version)
	mode := strings.ToLower(strings.TrimSpace(payload.Policy.Mode))
	if (mode == common.AppControlModeBlockUntrusted || mode == common.AppControlModeStrictAllowlist) &&
		(len(payload.Policy.BlockedNames) > 0 || len(payload.Policy.BlockedHashes) > 0) {
		go enforceDenylistOnRunningProcesses(eng)
	}
	return actionOK("appcontrol policy applied (mode=%s, version=%d)", payload.Policy.Mode, payload.Policy.Version)
}

func enforceDenylistOnRunningProcesses(eng *appcontrol.Engine) {
	if eng == nil || globalState.IsProtectionPaused() {
		return
	}
	policy := eng.GetPolicy()
	if len(policy.BlockedNames) == 0 && len(policy.BlockedHashes) == 0 {
		return
	}
	procs, err := snapshotProcessesLight()
	if err != nil {
		return
	}
	blockedNames := make(map[string]bool, len(policy.BlockedNames))
	for _, n := range policy.BlockedNames {
		if nl := strings.ToLower(strings.TrimSpace(n)); nl != "" {
			blockedNames[nl] = true
		}
	}
	blockedHashes := make(map[string]bool, len(policy.BlockedHashes))
	for _, h := range policy.BlockedHashes {
		if hl := strings.ToLower(strings.TrimSpace(h)); hl != "" {
			blockedHashes[hl] = true
		}
	}
	selfPID := uint32(os.Getpid())
	for _, p := range procs {
		if p.ProcessID < minUserPID || p.ProcessID == selfPID || isProtectedProcess(p) {
			continue
		}
		resolved := appcontrol.ResolveExecutablePath(p.ExePath)
		nameLower := strings.ToLower(strings.TrimSpace(p.Name))
		baseLower := strings.ToLower(filepath.Base(strings.ReplaceAll(resolved, `\`, "/")))
		matched := blockedNames[nameLower] || (baseLower != "" && blockedNames[baseLower])
		sha := ""
		if !matched && len(blockedHashes) > 0 && resolved != "" {
			sha = strings.ToLower(strings.TrimSpace(computeFileSHA256(resolved)))
			if sha != "" && blockedHashes[sha] {
				matched = true
			}
		}
		if !matched {
			continue
		}
		_ = killPID(p.ProcessID)
		reason := "aplicación bloqueada explícitamente por política (terminada en ejecución)"
		globalState.AddDetection(LocalDetection{
			Severity:    "high",
			Source:      "appcontrol",
			RuleID:      "appcontrol/denylist",
			Title:       fmt.Sprintf("Control de Apps [blocked]: %s", p.Name),
			Description: reason,
			ProcessName: p.Name,
			PID:         strconv.FormatUint(uint64(p.ProcessID), 10),
			FilePath:    resolved,
			Status:      "mitigated",
		})
		emitAppControlEvent(common.AppControlEventPayload{
			EventID:     eventID("appctl"),
			HostID:      globalState.HostID(),
			Action:      "blocked",
			Category:    "denylist",
			Reason:      reason,
			PID:         p.ProcessID,
			ProcessName: p.Name,
			FilePath:    resolved,
			SHA256:      sha,
			PolicyMode:  policy.Mode,
			Timestamp:   time.Now().Unix(),
		})
	}
}

func inspectInstalledAppBinaries(installLoc, appName string) actionResult {
	dir := strings.TrimSpace(installLoc)
	if dir == "" && strings.TrimSpace(appName) != "" {
		target := strings.ToLower(strings.TrimSpace(appName))
		inv := posture.CollectInventory()
		var matched *posture.PackageInfo
		for i := range inv {
			if strings.EqualFold(strings.TrimSpace(inv[i].Name), target) {
				matched = &inv[i]
				break
			}
		}
		if matched == nil {
			for i := range inv {
				if strings.Contains(strings.ToLower(inv[i].Name), target) {
					matched = &inv[i]
					break
				}
			}
		}
		if matched != nil {
			if dirs := posture.CollectInventoryInstallDirs([]posture.PackageInfo{*matched}); len(dirs) > 0 {
				dir = dirs[0]
			}
		}
	}
	if dir == "" || isUnsafeInspectRoot(dir) {
		raw, _ := json.Marshal(map[string]interface{}{
			"names":       []string{},
			"hashes":      []string{},
			"paths":       []string{},
			"install_dir": dir,
		})
		return actionResult{Success: true, Message: string(raw)}
	}

	report := appcontrol.CaptureBaselineDirs(globalState.HostID(), runtime.GOOS, nil, []string{dir}, 100, resolveAppControlSig)
	nameSet := make(map[string]bool)
	hashSet := make(map[string]bool)
	var names []string
	var hashes []string
	var paths []string
	for _, e := range report.Entries {
		base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(e.Path), `\`, "/")))
		if base != "" && !nameSet[base] {
			nameSet[base] = true
			names = append(names, base)
		}
		sha := strings.ToLower(strings.TrimSpace(e.SHA256))
		if sha != "" && !hashSet[sha] {
			hashSet[sha] = true
			hashes = append(hashes, sha)
		}
		paths = append(paths, e.Path)
	}
	raw, err := json.Marshal(map[string]interface{}{
		"names":       names,
		"hashes":      hashes,
		"paths":       paths,
		"install_dir": dir,
	})
	if err != nil {
		return actionFail("inspect_app_binaries encode failed: %v", err)
	}
	return actionResult{Success: true, Message: string(raw)}
}

func isUnsafeInspectRoot(dir string) bool {
	norm := strings.TrimRight(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(dir), `\`, "/")), "/")
	switch norm {
	case "", "c:", "c:/windows", "c:/windows/system32", "c:/program files", "c:/program files (x86)",
		"/", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/bin", "/sbin", "/lib", "/opt":
		return true
	}
	return false
}

func enforceAppControlOnProcess(d *collectors.ProcessData) {
	if d == nil || d.Baseline || globalState.IsProtectionPaused() {
		return
	}
	eng := getAppControlEngine()
	if eng == nil {
		return
	}
	resolvedPath := appcontrol.ResolveExecutablePath(d.Path)
	cand := appcontrol.ProcessCandidate{
		PID:         uint32(d.ID),
		ProcessName: d.Name,
		FilePath:    resolvedPath,
		CommandLine: d.CommandLine,
		ParentName:  d.ParentName,
		User:        d.Username,
		SHA256:      d.Hash,
		OS:          runtime.GOOS,
		IsContainer: d.IsContainer || appcontrol.IsContainerProcess(uint32(d.ID)),
	}
	// Active Anti-Tamper: block attempts to stop/kill/delete Sentinel even if AppControl mode is off.
	if os.Getenv("SENTINEL_TAMPER_PROTECT") != "false" && !eng.IsAuthorizedInstall() {
		if reason, isTamper := appcontrol.DetectAgentTamperAttempt(cand, uint32(os.Getpid())); isTamper {
			if d.ID >= minUserPID && uint32(d.ID) != uint32(os.Getpid()) {
				_ = killPID(uint32(d.ID))
			}
			globalState.AddDetection(LocalDetection{
				Severity:    "critical",
				Source:      "anti_tamper",
				RuleID:      "tamper/stop_attempt",
				Title:       "Intento de detener Sentinel bloqueado",
				Description: reason,
				ProcessName: d.Name,
				PID:         strconv.Itoa(d.ID),
				FilePath:    resolvedPath,
				Status:      "mitigated",
			})
			emitApexTelemetryEvent("tamper", "critical", "Intento de detener Sentinel bloqueado", reason, "T1562.001", uint32(d.ID), resolvedPath, 100)
			return
		}
	}
	policy := eng.GetPolicy()
	if policy.Mode == "" || policy.Mode == common.AppControlModeOff {
		return
	}
	if runtime.GOOS == "windows" && resolvedPath != "" {
		meta := lookupExeMeta(resolvedPath)
		if cand.SHA256 == "" {
			cand.SHA256 = meta.sha256
		}
		cand.SignedValid = meta.signedValid || meta.catalogSigned
		cand.Signer = meta.signer
		cand.ProductName = meta.productName
	}

	dec := eng.Evaluate(cand)
	if dec.HashUpdated {
		log.Printf("appcontrol: auto-updated hash for %s (%s -> %s)", d.Name, dec.OldSHA256, dec.NewSHA256)
		emitAppControlEvent(common.AppControlEventPayload{
			EventID:     eventID("appctl"),
			HostID:      globalState.HostID(),
			Action:      "hash_updated",
			Category:    "baseline_update",
			Reason:      dec.Reason,
			PID:         uint32(d.ID),
			ProcessName: d.Name,
			FilePath:    resolvedPath,
			SHA256:      dec.NewSHA256,
			OldSHA256:   dec.OldSHA256,
			SignedValid: cand.SignedValid,
			Signer:      cand.Signer,
			PolicyMode:  dec.Mode,
			Timestamp:   time.Now().Unix(),
		})
	}
	if dec.Allowed {
		return
	}

	actionTaken := dec.Action
	if dec.Enforce {
		// Kill immediately (<5ms) BEFORE any slow snapshot, quarantine, or UI dialog.
		if d.ID >= minUserPID && uint32(d.ID) != uint32(os.Getpid()) {
			_ = killPID(uint32(d.ID))
		}
		if policy.AutoQuarantineBlocked && resolvedPath != "" {
			if _, err := os.Stat(resolvedPath); err == nil {
				actionTaken = "quarantined"
				go func(p string) {
					time.Sleep(50 * time.Millisecond)
					_ = quarantineFileWithMeta(p, "Cuarentena automática por Control de Aplicaciones", "appcontrol")
				}(resolvedPath)
			}
		}
		if sharedApex.bpf != nil && resolvedPath != "" {
			sharedApex.bpf.BlockExecPath(resolvedPath)
		}
		if !shouldEmitAppControlEvent(d.Name, resolvedPath, dec.Category, time.Now()) {
			return
		}
		// NEVER block pumpEvents with WTSSendMessageW (60s modal wait!).
		if policy.NotifyUser && appCtlNotifyActive.CompareAndSwap(false, true) {
			procName := d.Name
			reason := dec.Reason
			go func() {
				defer appCtlNotifyActive.Store(false)
				notifyThreatFn(
					"Software no autorizado bloqueado",
					fmt.Sprintf("Se impidió ejecutar %s (%s). Contacte con TI si necesita autorización.", procName, reason),
					"high",
					procName,
					"", // empty PID => informational OK box (already terminated)
				)
			}()
		}
	} else if !shouldEmitAppControlEvent(d.Name, resolvedPath, dec.Category, time.Now()) {
		return
	}

	ev := common.AppControlEventPayload{
		EventID:     eventID("appctl"),
		HostID:      globalState.HostID(),
		Action:      actionTaken,
		Category:    dec.Category,
		Reason:      dec.Reason,
		PID:         uint32(d.ID),
		ProcessName: d.Name,
		FilePath:    resolvedPath,
		CommandLine: d.CommandLine,
		ParentName:  d.ParentName,
		User:        d.Username,
		SHA256:      cand.SHA256,
		SignedValid: cand.SignedValid,
		Signer:      cand.Signer,
		PolicyMode:  dec.Mode,
		Timestamp:   time.Now().Unix(),
	}

	status := "active"
	if dec.Enforce {
		status = "mitigated"
	}
	globalState.AddDetection(LocalDetection{
		Severity:    "high",
		Source:      "appcontrol",
		RuleID:      "appcontrol/" + dec.Category,
		Title:       fmt.Sprintf("Control de Apps [%s]: %s", actionTaken, d.Name),
		Description: dec.Reason,
		ProcessName: d.Name,
		PID:         strconv.Itoa(d.ID),
		FilePath:    resolvedPath,
		Status:      status,
	})

	emitAppControlEvent(ev)
}

func emitAppControlEvent(ev common.AppControlEventPayload) {
	chPtr := agentEventsChan.Load()
	if chPtr == nil || *chPtr == nil {
		return
	}
	encoded, err := common.EncodeAppControlEvent(ev)
	if err != nil {
		return
	}
	event := &pb.Event{
		EventId:   ev.EventID,
		HostId:    ev.HostID,
		EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: ev.Timestamp,
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    ev.FilePath,
			Sha256:      ev.SHA256,
			ProcessName: encoded,
			Pid:         int32(ev.PID),
			Timestamp:   ev.Timestamp,
		}},
	}
	select {
	case *chPtr <- event:
	default:
	}
}
