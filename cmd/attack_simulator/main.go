package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"
)

var serverURL = getEnv("SENTINEL_SERVER_URL", "http://localhost:8080")
var hostID = "TEST-HOST-001"

// apiKey se lee de SENTINEL_API_KEY (la misma que usa el servidor).
var apiKey = os.Getenv("SENTINEL_API_KEY")

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func main() {
	hostname, _ := os.Hostname()
	if hostname != "" {
		hostID = fmt.Sprintf("%s-%d", hostname, time.Now().Unix()%10000)
	}

	fmt.Println("==================================================")
	fmt.Println("SENTINEL EDR - Simulador de Ataque (REST API)")
	fmt.Println("==================================================")
	fmt.Println()
	fmt.Println("Este programa genera eventos maliciosos para probar el EDR")
	fmt.Println()

	if len(os.Args) > 1 {
		arg := os.Args[1]
		switch arg {
		case "1":
			simulateSuspiciousProcess()
			return
		case "2":
			simulateMaliciousIP()
			return
		case "3":
			simulateNonStandardPort()
			return
		case "4":
			simulateMasquerading()
			return
		case "5", "all":
			simulateAllAttacks()
			return
		}
	}

	showMenu()
}

func showMenu() {
	fmt.Println("[1] Proceso sospechoso (no firmado, temp)")
	fmt.Println("[2] Conexion a IP maliciosa (C2)")
	fmt.Println("[3] Puerto no estandar (exfiltracion)")
	fmt.Println("[4] Masquerading (suplantacion)")
	fmt.Println("[5] TODOS LOS ATAQUES")
	fmt.Println("[0] Salir")
	fmt.Println()
	fmt.Print("Opcion: ")

	var opcion string
	fmt.Scanln(&opcion)
	fmt.Println()

	switch opcion {
	case "1":
		simulateSuspiciousProcess()
	case "2":
		simulateMaliciousIP()
	case "3":
		simulateNonStandardPort()
	case "4":
		simulateMasquerading()
	case "5":
		simulateAllAttacks()
	case "0":
		fmt.Println("Adios!")
		os.Exit(0)
	default:
		fmt.Println("Opcion invalida")
	}
	fmt.Println()
	showMenu()
}

func simulateSuspiciousProcess() {
	fmt.Println("SIMULANDO: Proceso Sospechoso")
	fmt.Println("  Ejecutando: svch0st.exe desde C:/Temp/")
	fmt.Println("  - No firmado digitalmente")
	fmt.Println("  - Ubicacion en TEMP")
	fmt.Println()
	sendEvent("process", map[string]interface{}{
		"event_id":   fmt.Sprintf("suspicious_svch0st_%d", time.Now().UnixNano()),
		"host_id":    hostID,
		"event_type": "process",
		"timestamp":  time.Now().Unix(),
		"process": map[string]interface{}{
			"name":         "svch0st.exe",
			"path":         "C:/Temp/svch0st.exe",
			"pid":          12345 + time.Now().Unix()%10000,
			"command_line": "powershell -encodedcommand ABC123",
			"parent_name":  "cmd.exe",
			"parent_pid":   1234,
			"user":         "TEST\\Admin",
			"signed":       false,
			"signer":       "",
		},
	})
	fmt.Println("  Evento enviado (Score esperado: 35-50)")
}

func simulateMaliciousIP() {
	fmt.Println("SIMULANDO: Conexion C2")
	fmt.Println("  IP: 91.219.236.166:4444")
	fmt.Println("  Proceso: powershell.exe")
	fmt.Println()
	sendEvent("network", map[string]interface{}{
		"event_id":   fmt.Sprintf("network_c2_%d", time.Now().UnixNano()),
		"host_id":    hostID,
		"event_type": "network",
		"timestamp":  time.Now().Unix(),
		"network": map[string]interface{}{
			"protocol":       "TCP",
			"local_address":  "192.168.1.100",
			"local_port":     54321,
			"remote_address": "91.219.236.166",
			"remote_port":    4444,
			"state":          "ESTABLISHED",
			"pid":            1234,
			"process_name":   "powershell.exe",
		},
		"threat_intel": map[string]interface{}{
			"is_malicious":      true,
			"malicious_score":   85,
			"threat_categories": []string{"malware", "c2"},
		},
	})
	fmt.Println("  Evento enviado (Score esperado: 60-80)")
}

func simulateNonStandardPort() {
	fmt.Println("SIMULANDO: Exfiltracion")
	fmt.Println("  Puerto: 9000")
	fmt.Println("  Proceso: upload.exe")
	fmt.Println()
	sendEvent("network", map[string]interface{}{
		"event_id":   fmt.Sprintf("network_exfil_%d", time.Now().UnixNano()),
		"host_id":    hostID,
		"event_type": "network",
		"timestamp":  time.Now().Unix(),
		"network": map[string]interface{}{
			"protocol":       "TCP",
			"local_address":  "192.168.1.100",
			"local_port":     54321,
			"remote_address": "203.0.113.50",
			"remote_port":    9000,
			"state":          "ESTABLISHED",
			"pid":            5678,
			"process_name":   "upload.exe",
		},
		"threat_intel": map[string]interface{}{
			"is_malicious":      false,
			"malicious_score":   25,
			"threat_categories": []string{},
		},
	})
	fmt.Println("  Evento enviado (Score esperado: 50-70)")
}

func simulateMasquerading() {
	fmt.Println("SIMULANDO: Masquerading")
	fmt.Println("  Nombre: expl0rer.exe")
	fmt.Println("  Ubicacion: C:/Temp/")
	fmt.Println()
	sendEvent("process", map[string]interface{}{
		"event_id":   fmt.Sprintf("masquerading_%d", time.Now().UnixNano()),
		"host_id":    hostID,
		"event_type": "process",
		"timestamp":  time.Now().Unix(),
		"process": map[string]interface{}{
			"name":         "expl0rer.exe",
			"path":         "C:/Temp/expl0rer.exe",
			"pid":          9999,
			"command_line": "expl0rer.exe /c calc.exe",
			"parent_name":  "cmd.exe",
			"parent_pid":   1234,
			"user":         "TEST\\Admin",
			"signed":       false,
			"signer":       "",
			"masquerading": true,
		},
	})
	fmt.Println("  Evento enviado (Score esperado: 40-60)")
}

func simulateAllAttacks() {
	fmt.Println("EJECUTANDO TODOS LOS ATAQUES")
	fmt.Println()
	time.Sleep(300 * time.Millisecond)
	fmt.Println("  [1/4] Proceso sospechoso...")
	simulateSuspiciousProcess()
	fmt.Println()
	time.Sleep(300 * time.Millisecond)
	fmt.Println("  [2/4] Conexion C2...")
	simulateMaliciousIP()
	fmt.Println()
	time.Sleep(300 * time.Millisecond)
	fmt.Println("  [3/4] Exfiltracion...")
	simulateNonStandardPort()
	fmt.Println()
	time.Sleep(300 * time.Millisecond)
	fmt.Println("  [4/4] Masquerading...")
	simulateMasquerading()
	fmt.Println()
	fmt.Println("TODOS LOS EVENTOS ENVIADOS - Revisa la UI en http://localhost:3002")
}

func sendEvent(eventType string, data map[string]interface{}) {
	jsonData, err := json.Marshal(data)
	if err != nil {
		fmt.Printf("Error serializando evento: %v\n", err)
		return
	}

	url := fmt.Sprintf("%s/api/v1/events", serverURL)
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonData))
	if err != nil {
		fmt.Printf("Error creando peticion: %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("Error enviando evento: %v\n", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		fmt.Printf("  Evento %s enviado correctamente (HTTP %d)\n", eventType, resp.StatusCode)
	} else if resp.StatusCode == http.StatusUnauthorized {
		fmt.Println("  Error 401: configura SENTINEL_API_KEY con la misma clave del servidor")
	} else {
		fmt.Printf("  Error del servidor (HTTP %d)\n", resp.StatusCode)
	}
}

func init() {
	log.SetFlags(0)
	log.SetPrefix("")
}
