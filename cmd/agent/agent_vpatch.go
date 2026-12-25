package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"sentinel/pkg/agent/vpatch"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

var (
	vpatchMgrMu sync.RWMutex
	vpatchMgr   *vpatch.Manager
)

func initLocalVPatch() {
	hostID := globalState.HostID()
	mgr := vpatch.NewManager(hostID, stateDirectory(), serverAddress(), handleLocalVPatchEvent)
	report := mgr.LoadPersisted()
	globalState.SetVPatchStats(report.ActiveRules, report.BlockedCount)

	vpatchMgrMu.Lock()
	vpatchMgr = mgr
	vpatchMgrMu.Unlock()

	if report.ActiveRules > 0 {
		log.Printf("vpatch: restored %d active shield rule(s) (%d proxies, %d net rules)",
			report.ActiveRules, report.ActiveProxies, report.ActiveNetRules)
	}
}

func shutdownLocalVPatch() {
	vpatchMgrMu.Lock()
	mgr := vpatchMgr
	vpatchMgr = nil
	vpatchMgrMu.Unlock()
	if mgr != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		mgr.Shutdown(ctx)
	}
}

func getVPatchManager() *vpatch.Manager {
	vpatchMgrMu.RLock()
	defer vpatchMgrMu.RUnlock()
	return vpatchMgr
}

func handleLocalVPatchEvent(ev common.VirtualPatchEventPayload) {
	if mgr := getVPatchManager(); mgr != nil {
		st := mgr.Status()
		globalState.SetVPatchStats(st.ActiveRules, st.BlockedCount)
	}

	// Record locally for the endpoint UI / tray.
	title := fmt.Sprintf("Escudo CVE [%s]: %s", ev.ActionTaken, ev.RuleName)
	if ev.CVEID != "" {
		title = fmt.Sprintf("Escudo %s [%s]: %s", ev.CVEID, ev.ActionTaken, ev.RuleName)
	}
	desc := fmt.Sprintf("Capa %s: origen=%s %s %s (patrón=%s)", ev.Layer, ev.ClientIP, ev.Method, ev.Path, ev.PatternID)
	status := "active"
	if ev.ActionTaken == "blocked" || ev.ActionTaken == "rate_limited" || ev.ActionTaken == "contained" {
		status = "mitigated"
	}
	globalState.AddDetection(LocalDetection{
		Severity:    ev.Severity,
		Source:      "virtual_patch",
		RuleID:      ev.RuleID,
		Title:       title,
		Description: desc,
		ProcessName: ev.ProcessName,
		PID:         fmt.Sprintf("%d", ev.PID),
		Status:      status,
	})

	// Forward structured event to server through the existing HashEvent channel.
	encoded, err := common.EncodeVirtualPatchPayload(ev)
	if err != nil {
		return
	}
	chPtr := agentEventsChan.Load()
	if chPtr == nil {
		return
	}
	event := &pb.Event{
		EventId:   eventID("vpatch"),
		HostId:    globalState.HostID(),
		EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: ev.Timestamp,
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    ev.Path,
			ProcessName: encoded,
			Pid:         int32(ev.PID),
			Timestamp:   ev.Timestamp,
		}},
	}
	select {
	case *chPtr <- event:
	default:
		log.Printf("vpatch: event queue full, dropping alert for %s", ev.RuleID)
	}
}

func applyVPatchSync(payload *common.VirtualPatchSyncPayload) actionResult {
	mgr := getVPatchManager()
	if mgr == nil {
		initLocalVPatch()
		mgr = getVPatchManager()
	}
	if mgr == nil {
		return actionFail("virtual patch manager not initialized")
	}
	var rules []common.VirtualPatchRule
	if payload != nil {
		rules = payload.Rules
	}
	report := mgr.SyncRules(rules)
	globalState.SetVPatchStats(report.ActiveRules, report.BlockedCount)
	raw, err := json.Marshal(report)
	if err != nil {
		return actionFail("encode vpatch status failed: %v", err)
	}
	return actionResult{Success: len(report.Errors) == 0, Message: string(raw)}
}

func getVPatchStatus() actionResult {
	mgr := getVPatchManager()
	if mgr == nil {
		return actionFail("virtual patch manager not initialized")
	}
	report := mgr.Status()
	raw, err := json.Marshal(report)
	if err != nil {
		return actionFail("encode vpatch status failed: %v", err)
	}
	return actionResult{Success: true, Message: string(raw)}
}
