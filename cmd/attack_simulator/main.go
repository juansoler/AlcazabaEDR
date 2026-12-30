package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

var serverURL = getEnv("SENTINEL_SERVER_URL", "http://localhost:8080")
var apiKey = os.Getenv("SENTINEL_API_KEY")

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

var cliScenarios = []struct {
	num   string
	id    string
	label string
}{
	{"1", "ransomware", "Ransomware y Cifradores (vssadmin + alta entropía + nota rescate)"},
	{"2", "deception", "Señuelos y Honeytokens (.env.backup.canary + acceso PowerShell)"},
	{"3", "exfiltration", "Exfiltración No Autorizada (rclone + puerto 9000)"},
	{"4", "ssh_unauthorized", "SSH No Autorizado y Fuerza Bruta (authorized_keys + 4 IPs)"},
	{"5", "c2_network", "Conexiones C2 sospechosas y Reverse Shell Linux"},
	{"6", "credentials", "Robo de Credenciales (LSASS + Infostealer + exposición .env)"},
	{"7", "persistence_evasion", "Persistencia, Evasión, AMSI, Defender y Masquerading"},
	{"8", "lateral_movement", "Movimiento Lateral (WMI + ClickFix mshta + Office->PS->Net)"},
	{"9", "cve_exploit", "Explotación CVE-2024-4577, CES, Patch Diff y Attack Path"},
	{"10", "ai_adversary", "Reconocimiento IA Distribuido y Adaptativo (4 IPs)"},
	{"11", "ai_agent_abuse", "Abuso de MCP y Prompt Injection (OWASP ASI01-ASI10)"},
}

func main() {
	fmt.Println("==========================================================")
	fmt.Println("ALCAZABA EDR - Batería de Simulacros Predictivos (11 tipos)")
	fmt.Println("==========================================================")
	fmt.Printf("Servidor: %s\n\n", serverURL)

	if len(os.Args) > 1 {
		arg := strings.ToLower(strings.TrimSpace(os.Args[1]))
		if arg == "all" || arg == "12" {
			runDrillScenario("all")
			return
		}
		if arg == "ssh" {
			arg = "ssh_unauthorized"
		} else if arg == "c2" {
			arg = "c2_network"
		} else if arg == "persistence" {
			arg = "persistence_evasion"
		} else if arg == "lateral" {
			arg = "lateral_movement"
		} else if arg == "cve" {
			arg = "cve_exploit"
		} else if arg == "adversary" {
			arg = "ai_adversary"
		} else if arg == "aisoc" {
			arg = "ai_agent_abuse"
		}
		for _, s := range cliScenarios {
			if arg == s.num || arg == s.id {
				runDrillScenario(s.id)
				return
			}
		}
		fmt.Printf("Escenario desconocido: %s\n", arg)
		os.Exit(1)
	}

	showMenu()
}

func showMenu() {
	for _, s := range cliScenarios {
		fmt.Printf("[%2s] %s\n", s.num, s.label)
	}
	fmt.Println("[12] EJECUTAR BATERIA COMPLETA (TODOS LOS SIMULACROS)")
	fmt.Println("[ 0] Salir")
	fmt.Println()
	fmt.Print("Opción: ")

	var opt string
	_, _ = fmt.Scanln(&opt)
	opt = strings.TrimSpace(opt)
	fmt.Println()

	if opt == "0" {
		os.Exit(0)
	}
	if opt == "12" || strings.EqualFold(opt, "all") {
		runDrillScenario("all")
	} else {
		found := false
		for _, s := range cliScenarios {
			if opt == s.num || strings.EqualFold(opt, s.id) {
				runDrillScenario(s.id)
				found = true
				break
			}
		}
		if !found {
			fmt.Println("Opción inválida")
		}
	}
	fmt.Println()
	showMenu()
}

func runDrillScenario(scenarioID string) {
	payload, _ := json.Marshal(map[string]string{"scenario": scenarioID})
	url := strings.TrimRight(serverURL, "/") + "/api/v1/predictive/drill/run"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		fmt.Printf("Error creando petición: %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("Error conectando con %s: %v\n", url, err)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		fmt.Printf("Error HTTP %d: configura SENTINEL_API_KEY con permisos admin\n", resp.StatusCode)
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Printf("Error del servidor (HTTP %d): %s\n", resp.StatusCode, string(body))
		return
	}

	var out struct {
		TotalScenarios int `json:"total_scenarios"`
		Passed         int `json:"passed"`
		Failed         int `json:"failed"`
		TotalAlerts    int `json:"total_alerts"`
		Results        []struct {
			ScenarioID      string   `json:"scenario_id"`
			Title           string   `json:"title"`
			MITRE           string   `json:"mitre"`
			EventsSent      int      `json:"events_sent"`
			AlertsTriggered int      `json:"alerts_triggered"`
			RuleIDs         []string `json:"rule_ids"`
			PredictiveHits  []string `json:"predictive_hits"`
			Passed          bool     `json:"passed"`
			DurationMs      int64    `json:"duration_ms"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		fmt.Println(string(body))
		return
	}

	for _, r := range out.Results {
		tag := "PASS"
		if !r.Passed {
			tag = "FAIL"
		}
		fmt.Printf("[%s] %-22s | %s | alertas=%d | predictivo=%d | %dms\n",
			tag, r.ScenarioID, r.MITRE, r.AlertsTriggered, len(r.PredictiveHits), r.DurationMs)
		if len(r.RuleIDs) > 0 {
			fmt.Printf("       reglas: %s\n", strings.Join(r.RuleIDs, ", "))
		}
		if len(r.PredictiveHits) > 0 {
			fmt.Printf("       hits:   %s\n", strings.Join(r.PredictiveHits, ", "))
		}
	}
	fmt.Printf("\nResumen: %d/%d PASS | %d alertas reales disparadas\n", out.Passed, out.TotalScenarios, out.TotalAlerts)
}

func init() {
	log.SetFlags(0)
	log.SetPrefix("")
}
