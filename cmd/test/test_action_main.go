//go:build ignore

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"time"
)

// TestActionResult resultado de la accion
type TestActionResult struct {
	ActionID   string `json:"action_id"`
	ActionType string `json:"action_type"`
	TargetID   string `json:"target_id"`
	Status     string `json:"status"`
	HostID     string `json:"host_id"`
	Message    string `json:"message"`
}

func main() {
	fmt.Println("==================================================")
	fmt.Println("SENTINEL EDR - Test de Acciones de Respuesta")
	fmt.Println("==================================================")
	fmt.Println()

	// Step 1: Verificar servidor
	fmt.Println("[1/5] Verificando servidor...")
	resp, err := http.Get("http://localhost:8080/api/v1/stats")
	if err != nil {
		fmt.Printf("ERROR: Servidor no disponible: %v\n", err)
		fmt.Println("Inicia el servidor primero: .\\sentinel-server.exe")
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	fmt.Println("[OK] Servidor encontrado")

	// Step 2: Obtener alertas
	fmt.Println("[2/5] Obteniendo alertas...")
	alertsResp, err := http.Get("http://localhost:8080/api/v1/alerts?limit=10")
	if err != nil {
		fmt.Printf("ERROR: %v\n", err)
		return
	}
	var alertsData struct {
		Alerts []struct {
			AlertID       string `json:"alert_id"`
			HostID        string `json:"host_id"`
			Title         string `json:"title"`
			Severity      string `json:"severity"`
			Score         int32  `json:"score"`
			DetectionType string `json:"detection_type"`
		} `json:"alerts"`
	}
	json.NewDecoder(alertsResp.Body).Decode(&alertsData)
	alertsResp.Body.Close()

	if len(alertsData.Alerts) == 0 {
		fmt.Println("[WARN] No hay alertas, las acciones se encolaran")
	} else {
		fmt.Printf("[OK] %d alertas encontradas\n", len(alertsData.Alerts))
		for i, a := range alertsData.Alerts {
			fmt.Printf("  [%d] %s - %s (Score: %d) - Host: %s\n", i+1, a.Severity, a.Title, a.Score, a.HostID)
		}
	}

	// Step 3: Iniciar proceso de prueba
	fmt.Println("[3/5] Iniciando proceso de prueba...")
	cmd := exec.Command("powershell", "-Command", "Start-Sleep -Seconds 60")
	err = cmd.Start()
	if err != nil {
		fmt.Printf("[ERROR] No se pudo iniciar el proceso: %v\n", err)
		return
	}
	testPID := cmd.Process.Pid

	fmt.Printf("[OK] Proceso iniciado: PID=%d\n", testPID)
	fmt.Println("      (Este proceso se cerrara en 60 segundos automaticamente si no se termina antes)")

	// Step 4: Enviar accion de terminar
	fmt.Println("[4/5] Enviando accion de TERMINATE al agente...")

	actionData := map[string]interface{}{
		"action_type": "terminate",
		"target_id":   fmt.Sprintf("%d", testPID),
		"target_type": "process",
		"reason":      "Test automatico de terminacion",
	}
	jsonData, _ := json.Marshal(actionData)

	actionResp, err := http.Post(
		"http://localhost:8080/api/v1/alerts/test-action-001/action",
		"application/json",
		nil,
	)
	if err != nil {
		fmt.Printf("[WARN] Error conectando al servidor: %v\n", err)
		fmt.Println("       Verifica que el servidor este ejecutandose")
	} else {
		var result TestActionResult
		json.NewDecoder(actionResp.Body).Decode(&result)
		actionResp.Body.Close()
		fmt.Printf("[RESPONSE] Status: %s, HostID: %s, Message: %s\n", result.Status, result.HostID, result.Message)
	}
	_ = jsonData // evitar warning

	// Step 5: Verificar proceso
	fmt.Println("[5/5] Verificando estado del proceso (esperando 3 segundos)...")
	time.Sleep(3 * time.Second)

	proc, err := os.FindProcess(testPID)
	if err != nil {
		fmt.Printf("[OK] Proceso %d NO existe (fue terminado correctamente)\n", testPID)
	} else {
		// Verificar si el proceso todavia esta corriendo
		err := proc.Signal(os.Signal(nil))
		if err != nil {
			fmt.Printf("[OK] Proceso %d fue terminado\n", testPID)
		} else {
			fmt.Printf("[INFO] Proceso %d todavia esta ejecutandose\n", testPID)
			fmt.Println()
			fmt.Println("POSIBLES CAUSAS:")
			fmt.Println("  1. El agente no esta conectado al servidor")
			fmt.Println("  2. El host_id de la alerta no coincide con el agente")
			fmt.Println("  3. El proceso tiene privilegios elevados")
			fmt.Println()
			fmt.Println("ACCIONES A TOMAR:")
			fmt.Println("  1. Verificar que el agente esta ejecutandose (systray icon)")
			fmt.Println("  2. Verificar logs del servidor para 'ACTION SENT'")
			fmt.Println("  3. Verificar logs del agente para 'Received action'")
			fmt.Println()
			fmt.Println("COMANDOS DE DEBUG:")
			fmt.Println("  Ver agentes conectados:")
			fmt.Println("    curl http://localhost:8080/api/v1/agents")
			fmt.Println()
			fmt.Println("  Forzar cierre manual:")
			fmt.Println("    taskkill /PID " + fmt.Sprintf("%d", testPID))
		}
	}

	fmt.Println()
	fmt.Println("==================================================")
	fmt.Println("RESUMEN")
	fmt.Println("==================================================")
	fmt.Println()
	fmt.Println("Proceso de prueba: PID=" + fmt.Sprintf("%d", testPID))
	fmt.Println("Accion enviada: terminate")
	fmt.Println()
	fmt.Println("REVISA LOS LOGS:")
	fmt.Println("  Servidor: Busca 'ACTION'")
	fmt.Println("  Agente: Busca 'Received action' y 'terminate'")
	fmt.Println()

	// Cleanup - kill process after 55 seconds
	go func() {
		time.Sleep(55 * time.Second)
		p, _ := os.FindProcess(testPID)
		if p != nil {
			p.Kill()
		}
	}()
}
