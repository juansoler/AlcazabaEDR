package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"sentinel/pkg/agent/amsi"
	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/agent/ebpf"
	"sentinel/pkg/agent/memscan"
	"sentinel/pkg/agent/mlav"
	"sentinel/pkg/agent/rollback"
	"sentinel/pkg/agent/tamper"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

type apexAgentRuntime struct {
	once      sync.Once
	mem       memscan.Scanner
	amsi      *amsi.Inspector
	ml        *mlav.Engine
	tamper    *tamper.Guard
	vault     *rollback.Vault
	bpf       *ebpf.Controller
	startedAt time.Time
}

var sharedApex apexAgentRuntime

func initApexRuntime() *apexAgentRuntime {
	sharedApex.once.Do(func() {
		dir := stateDirectory()
		var cfgPaths []string
		for _, name := range []string{"agent.id", "config.json"} {
			p := filepath.Join(dir, name)
			if _, err := os.Stat(p); err == nil {
				cfgPaths = append(cfgPaths, p)
			}
		}

		tg := tamper.NewGuard(cfgPaths, func(ev tamper.TamperEvent) {
			log.Printf("ANTI-TAMPER [%s]: %s (%s)", ev.Severity, ev.Kind, ev.Description)
			globalState.AddDetection(LocalDetection{
				Severity:    ev.Severity,
				Source:      "anti_tamper",
				RuleID:      "tamper/" + ev.Kind,
				Title:       "Intento de manipulación del agente detectado",
				Description: ev.Description,
				FilePath:    ev.Path,
				Status:      "detected",
			})
			emitApexTelemetryEvent("tamper", ev.Severity, "Agent tamper: "+ev.Kind, ev.Description, "T1562.001", 0, ev.Path, 100)
		})
		tg.Harden()

		bpfCtrl := ebpf.NewController(ebpf.EnforcementPolicy{
			EnforceMode:       true,
			AntiTamperEnabled: true,
			ProtectedPID:      uint32(os.Getpid()),
			ProtectedPaths:    []ebpf.ProtectedTarget{{Path: dir}},
		})
		st := bpfCtrl.Status()
		tg.SetBPFAntiKill(st.Mode == ebpf.ModeEnforcing)

		vault, err := rollback.OpenVault(filepath.Join(dir, "rollback_vault"), 256<<20)
		if err != nil {
			log.Printf("apex: rollback vault disabled: %v", err)
		}

		sharedApex.mem = memscan.DefaultScanner()
		sharedApex.amsi = amsi.NewInspector()
		sharedApex.ml = mlav.NewEngine()
		sharedApex.tamper = tg
		sharedApex.vault = vault
		sharedApex.bpf = bpfCtrl
		sharedApex.startedAt = time.Now().UTC()
	})
	return &sharedApex
}

func startApexDefenseLoops(ctx context.Context) {
	rt := initApexRuntime()

	// Seed rollback vault with user Documents directory asynchronously (bounded).
	if rt.vault != nil {
		go func() {
			if home, err := os.UserHomeDir(); err == nil && home != "" {
				docs := filepath.Join(home, "Documents")
				if _, err := os.Stat(docs); err == nil {
					if n := rt.vault.SeedDirectories([]string{docs}, 200); n > 0 {
						log.Printf("apex: rollback vault seeded %d snapshots from %s", n, docs)
					}
				}
			}
		}()
	}

	tamperTicker := time.NewTicker(30 * time.Second)
	defer tamperTicker.Stop()

	memTicker := time.NewTicker(60 * time.Second)
	defer memTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tamperTicker.C:
			if rt.tamper != nil {
				_, _ = rt.tamper.Check()
			}
		case <-memTicker.C:
			if globalState.IsProtectionPaused() || rt.mem == nil {
				continue
			}
			runLightMemorySweep(rt)
		}
	}
}

func runLightMemorySweep(rt *apexAgentRuntime) []memscan.Finding {
	procs, err := snapshotProcessesLight()
	if err != nil {
		return nil
	}
	var all []memscan.Finding
	scanned := 0
	selfPID := uint32(os.Getpid())
	for _, p := range procs {
		if scanned >= 20 {
			break
		}
		if p.ProcessID < minUserPID || p.ProcessID == selfPID || isProtectedProcess(p) {
			continue
		}
		scanned++
		findings, err := rt.mem.ScanProcess(p.ProcessID, p.Name, p.ExePath)
		if err != nil || len(findings) == 0 {
			continue
		}
		for _, f := range findings {
			all = append(all, f)
			globalState.AddDetection(LocalDetection{
				Severity:    f.Severity,
				Source:      "memscan",
				RuleID:      "memscan/" + string(f.Kind),
				Title:       "Anomalía en memoria: " + string(f.Kind),
				Description: f.Description,
				ProcessName: f.ProcessName,
				PID:         strconv.FormatUint(uint64(f.PID), 10),
				Status:      "detected",
			})
			emitApexTelemetryEvent("memscan", f.Severity, "Memory anomaly: "+string(f.Kind), f.Description, f.MITRE, f.PID, f.ProcessPath, f.Entropy)
		}
	}
	return all
}

func emitApexTelemetryEvent(subsystem, severity, title, desc, mitre string, pid uint32, path string, score float64) {
	hostID := globalState.HostID()
	if hostID == "" {
		return
	}
	ptr := agentEventsChan.Load()
	if ptr == nil || *ptr == nil {
		return
	}
	encoded := common.EncodeApexTelemetry(common.ApexTelemetryEnvelope{
		Subsystem:   subsystem,
		Severity:    severity,
		Title:       title,
		Description: desc,
		MITRE:       mitre,
		PID:         pid,
		Path:        path,
		Score:       score,
		Timestamp:   time.Now().Unix(),
	})
	if encoded == "" {
		return
	}
	ev := &pb.Event{
		EventId:   eventID("apex"),
		HostId:    hostID,
		EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: time.Now().Unix(),
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    path,
			ProcessName: encoded,
			Pid:         int32(pid),
			Timestamp:   time.Now().Unix(),
		}},
	}
	select {
	case *ptr <- ev:
	default:
	}
}

func handleApexAction(kind string, params ActionParameters) actionResult {
	rt := initApexRuntime()
	switch kind {
	case "apex_status":
		payload := map[string]any{
			"mlav_version": rt.ml.Version(),
			"tamper":       rt.tamper.Status(),
			"ebpf":         rt.bpf.Status(),
			"started_at":   rt.startedAt,
		}
		if rt.vault != nil {
			payload["rollback_vault"] = rt.vault.Status()
		}
		raw, _ := json.Marshal(payload)
		return actionOK("%s", string(raw))

	case "memory_scan":
		var findings []memscan.Finding
		if pid, err := strconv.ParseUint(params.TargetID, 10, 32); err == nil && pid > 0 {
			f, scanErr := rt.mem.ScanProcess(uint32(pid), params.ProcessName, params.FilePath)
			if scanErr != nil {
				return actionFail("memory_scan pid %d failed: %v", pid, scanErr)
			}
			findings = f
		} else {
			findings = runLightMemorySweep(rt)
		}
		raw, _ := json.Marshal(map[string]any{
			"findings": findings,
			"count":    len(findings),
		})
		return actionOK("%s", string(raw))

	case "rollback_ransomware":
		if rt.vault == nil {
			return actionFail("rollback vault is not initialized on this endpoint")
		}
		var report rollback.RestoreReport
		if params.TargetPath != "" {
			report = rt.vault.RestoreFiles([]string{params.TargetPath})
		} else {
			report = rt.vault.RestoreModifiedSince(time.Now().Add(-24 * time.Hour))
		}
		raw, _ := json.Marshal(report)
		return actionOK("%s", string(raw))

	default:
		return actionFail("unsupported apex action %q", kind)
	}
}

// inspectCommandWithAMSIAndShadowGuard analyzes process command lines for
// obfuscated scripts and ransomware backup/snapshot tampering.
func inspectCommandWithAMSIAndShadowGuard(p *collectors.ProcessData) {
	if p == nil || p.CommandLine == "" || globalState.IsProtectionPaused() {
		return
	}
	rt := initApexRuntime()
	if hit, reason := rollback.DetectShadowCopyTamper(p.CommandLine); hit {
		emitApexTelemetryEvent("rollback", "critical", "Backup/Shadow Copy Tamper", reason+": "+p.CommandLine, "T1490", uint32(p.ID), p.Path, 95)
	}
	if rt.amsi != nil && (len(p.CommandLine) >= 24) {
		res := rt.amsi.Inspect(p.Name, p.CommandLine)
		if res.Malicious {
			emitApexTelemetryEvent("amsi", "high", "Suspicious script / AMSI hit", res.Verdict+" ("+p.Name+")", "T1059.001", uint32(p.ID), p.Path, float64(res.Score))
		}
	}
}

// inspectDroppedFileWithMLAV runs fast offline static ML classification (PE/ELF/Mach-O/script)
// on newly observed dropped files and emits telemetry if classified as malicious.
func inspectDroppedFileWithMLAV(filePath string, sigChecked, signedValid, catalogSigned bool, signer string) {
	if filePath == "" || globalState.IsProtectionPaused() {
		return
	}
	info, err := os.Stat(filePath)
	if err != nil || info.IsDir() || info.Size() == 0 || info.Size() > 4<<20 {
		return
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return
	}
	rt := initApexRuntime()
	if rt.ml == nil {
		return
	}
	pred := rt.ml.ClassifyBytes(filePath, data, mlav.SignatureHint{
		Checked:       sigChecked,
		Valid:         signedValid,
		CatalogSigned: catalogSigned,
		Signer:        signer,
	})
	if pred.Verdict == "malicious" {
		globalState.AddDetection(LocalDetection{
			Severity:    "high",
			Source:      "mlav",
			RuleID:      "mlav/offline_malicious",
			Title:       "Detección NGAV ML offline: " + filepath.Base(filePath),
			Description: "Modelo local " + pred.ModelVersion + " clasificó el archivo como malicioso (score=" + strconv.FormatFloat(pred.Score, 'f', 2, 64) + ")",
			FilePath:    filePath,
			Status:      "detected",
		})
		emitApexTelemetryEvent("mlav", "high", "Offline NGAV ML malicious verdict", filePath, "T1204", 0, filePath, pred.Score)
	}
}
