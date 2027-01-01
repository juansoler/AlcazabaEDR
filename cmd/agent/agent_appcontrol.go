package main

import (
	"fmt"
	"log"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"

	"sentinel/pkg/agent/appcontrol"
	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

var (
	appControlMu    sync.RWMutex
	appControlEng   *appcontrol.Engine
	appCtlDedupMu   sync.Mutex
	appCtlDedupSeen = make(map[string]time.Time)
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

func beginAuthorizedAppControlInstall() {
	if eng := getAppControlEngine(); eng != nil {
		eng.BeginAuthorizedInstall()
	}
}

func endAuthorizedAppControlInstall() {
	if eng := getAppControlEngine(); eng != nil {
		eng.EndAuthorizedInstall()
	}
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
	return actionOK("appcontrol policy applied (mode=%s, version=%d)", payload.Policy.Mode, payload.Policy.Version)
}

func enforceAppControlOnProcess(d *collectors.ProcessData) {
	if d == nil || d.Baseline || globalState.IsProtectionPaused() {
		return
	}
	eng := getAppControlEngine()
	if eng == nil {
		return
	}
	policy := eng.GetPolicy()
	if policy.Mode == "" || policy.Mode == common.AppControlModeOff {
		return
	}

	cand := appcontrol.ProcessCandidate{
		PID:         uint32(d.ID),
		ProcessName: d.Name,
		FilePath:    d.Path,
		CommandLine: d.CommandLine,
		ParentName:  d.ParentName,
		User:        d.Username,
		SHA256:      d.Hash,
		OS:          runtime.GOOS,
		IsContainer: appcontrol.IsContainerProcess(uint32(d.ID)),
	}
	if runtime.GOOS == "windows" && d.Path != "" {
		meta := lookupExeMeta(d.Path)
		if cand.SHA256 == "" {
			cand.SHA256 = meta.sha256
		}
		cand.SignedValid = meta.signedValid || meta.catalogSigned
		cand.Signer = meta.signer
		cand.ProductName = meta.productName
	}

	dec := eng.Evaluate(cand)
	if dec.Allowed {
		return
	}

	actionTaken := dec.Action
	if dec.Enforce {
		res := terminateTree(ActionParameters{
			TargetID:        strconv.Itoa(d.ID),
			QuarantineImage: policy.AutoQuarantineBlocked && d.Path != "",
			AlertID:         "appcontrol",
		})
		if !res.Success && d.ID >= minUserPID && uint32(d.ID) != uint32(os.Getpid()) {
			_ = killPID(uint32(d.ID))
		}
		if policy.AutoQuarantineBlocked && d.Path != "" && res.Success {
			actionTaken = "quarantined"
		}
		if sharedApex.bpf != nil && d.Path != "" {
			sharedApex.bpf.BlockExecPath(d.Path)
		}
		if policy.NotifyUser && shouldEmitAppControlEvent(d.Name, d.Path, dec.Category, time.Now()) {
			notifyThreatFn(
				"Software no autorizado bloqueado",
				fmt.Sprintf("Se impidió ejecutar %s (%s). Contacte con TI si necesita autorización.", d.Name, dec.Reason),
				"high",
				d.Name,
				strconv.Itoa(d.ID),
			)
		}
	} else if !shouldEmitAppControlEvent(d.Name, d.Path, dec.Category, time.Now()) {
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
		FilePath:    d.Path,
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
		FilePath:    d.Path,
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
