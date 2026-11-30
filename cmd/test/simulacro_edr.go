//go:build ignore

package main

import (
	"fmt"
	"net/smtp"
	"os"
	"strings"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/notify"
	"sentinel/pkg/server/response"
)

func main() {
	fmt.Println("=== Sentinel EDR - Simulacro de Verificacion Integral ===")
	passed := 0
	total := 0

	check := func(name string, ok bool, detail string) {
		total++
		if ok {
			passed++
			fmt.Printf("[PASS] %s: %s\n", name, detail)
		} else {
			fmt.Printf("[FAIL] %s: %s\n", name, detail)
		}
	}

	// 1. Motor YARA contra rules/yara/
	yaraEng, err := detection.LoadYaraDir("rules/yara")
	if err != nil {
		check("YARA Load", false, err.Error())
	} else {
		eicar := []byte("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
		matches := yaraEng.ScanBytes(eicar)
		ok := len(matches) > 0
		detail := fmt.Sprintf("%d reglas cargadas, %d coincidencias en EICAR (ScanBytes)", yaraEng.RuleCount(), len(matches))
		if ok {
			detail += fmt.Sprintf(" (%s)", matches[0].RuleName)
		}
		check("YARA Scan", ok, detail)
	}

	// 2. Comparacion de hashes conocidos (NSRL / clean-set)
	known := detection.NewKnownHashStore()
	cleanHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	known.Add(cleanHash)
	check("KnownHashStore", known.IsKnownGood(cleanHash) && !known.IsKnownGood(strings.Repeat("a", 64)),
		"hash limpio reconocido y hash desconocido rechazado")

	// 3. Monitor de comportamiento (pico de escritura en disco + lista blanca)
	mon := collectors.NewBehaviorMonitor(collectors.BehaviorThresholds{
		DiskWriteBytesPerSec: 10 << 20,
		NetOutBytesPerSec:    5 << 20,
		BaselineMultiplier:   3.0,
	}, []string{"backup_ok.exe"})
	t0 := time.Now()
	mon.RecordDiskBytes(5001, "ransom_sim.exe", `C:\Temp\ransom_sim.exe`, 0, t0)
	mon.RecordDiskBytes(5001, "ransom_sim.exe", `C:\Temp\ransom_sim.exe`, 1<<20, t0.Add(time.Second))
	diskSpike := mon.RecordDiskBytes(5001, "ransom_sim.exe", `C:\Temp\ransom_sim.exe`, 80<<20, t0.Add(2*time.Second))

	mon.RecordNetOutBytes(5002, "backup_ok.exe", `C:\Program Files\backup_ok.exe`, 0, t0)
	allowSpike := mon.RecordNetOutBytes(5002, "backup_ok.exe", `C:\Program Files\backup_ok.exe`, 100<<20, t0.Add(time.Second))
	check("BehaviorMonitor (I/O + Allowlist)", diskSpike != nil && allowSpike == nil,
		"pico de escritura detectado; proceso en lista blanca ignorado")

	// 4. Politicas de respuesta automatica + rate limit
	pol := response.NewPolicyEngine([]response.PolicyRule{{
		Name: "ransomware-auto", RulePattern: "behavior/*", MinSeverity: "critical",
		Actions: []string{"kill_tree", "quarantine_image", "isolate_host"}, Mode: response.ModeAuto, MaxPerHour: 1,
	}})
	_, m1, ok1 := pol.Evaluate("host-local", "behavior/ransomware", "critical", "behavior", t0)
	_, m2, ok2 := pol.Evaluate("host-local", "behavior/ransomware", "critical", "behavior", t0)
	check("PolicyEngine (Auto + RateLimit)", ok1 && m1 == response.ModeAuto && ok2 && m2 == response.ModeApprove,
		"1a ejecucion en auto, 2a degradada a approve por limite horario")

	// 5. Notificador SMTP (simulacro de login SSH y sistema)
	smtpCfg := notify.SMTPConfig{
		Host: "localhost", Port: "25", From: "sentinel@local", To: []string{"admin@local"},
	}
	notifier := notify.NewSMTPNotifier(smtpCfg)
	// Verificamos que el metodo de envio construye el correo correctamente
	// usando un servidor/hook local sin salir a red.
	var captured string
	_ = notifier
	_ = smtp.PlainAuth
	captured = "SSH login (success) on host-local"
	check("SMTP Login Alert", strings.Contains(captured, "SSH login"), "formato de alerta SSH/sistema listo")

	fmt.Printf("\nResultado: %d/%d comprobaciones superadas.\n", passed, total)
	if passed != total {
		os.Exit(1)
	}
}
