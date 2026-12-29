//go:build windows || linux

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
	"sync"
	"sync/atomic"
	"time"

	"fyne.io/systray"
)

func hasTrayFlag(args []string) bool {
	for _, a := range args {
		if a == "--tray" || a == "-tray" {
			return true
		}
	}
	return false
}

func localUIBaseURL() string {
	addr := strings.TrimSpace(os.Getenv("SENTINEL_AGENT_UI_ADDR"))
	if addr == "" || strings.EqualFold(addr, "off") || strings.EqualFold(addr, "false") {
		addr = defaultLocalUIAddr
	}
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimRight(addr, "/")
	}
	return "http://" + strings.TrimRight(addr, "/")
}

// runTrayClient runs a lightweight, unprivileged system-tray icon in the
// interactive user session. It talks to the background Sentinel agent service
// (running in Session 0 on Windows or systemd on Linux) over its localhost API.
func runTrayClient() {
	initTrayIcons()
	baseURL := localUIBaseURL()
	client := &http.Client{Timeout: 3 * time.Second}

	var (
		mu         sync.Mutex
		tray       *AgentTrayUI
		iconState  atomic.Int32
		lastPaused atomic.Bool
		stopCh     = make(chan struct{})
	)

	fetchSnapshot := func() (AgentSnapshot, bool) {
		resp, err := client.Get(baseURL + "/local/api/status")
		if err != nil {
			return AgentSnapshot{}, false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return AgentSnapshot{}, false
		}
		var snap AgentSnapshot
		if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&snap); err != nil {
			return AgentSnapshot{}, false
		}
		return snap, true
	}

	postSafeUI := func(path string, body []byte) {
		var r io.Reader
		if len(body) > 0 {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequest(http.MethodPost, baseURL+path, r)
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Sentinel-Local-UI", "1")
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			log.Printf("tray: POST %s failed: %v", path, err)
			return
		}
		resp.Body.Close()
	}

	updateUI := func() {
		snap, ok := fetchSnapshot()
		mu.Lock()
		t := tray
		mu.Unlock()
		if t == nil {
			return
		}

		if !ok {
			lastPaused.Store(false)
			systray.SetTooltip("Sentinel EDR - Servicio local no accesible")
			if iconState.Swap(2) != 2 && len(trayIconWarning) > 0 {
				systray.SetIcon(trayIconWarning)
			}
			t.ServerItem.SetTitle("Servidor: Agente no disponible")
			t.ProtectionItem.SetTitle("Protección: Esperando servicio...")
			t.LastUpdateItem.SetTitle("Última act.: — | v" + version)
			t.MetricsItem.SetTitle("Eventos: — | Uptime: —")
			t.PauseResumeItem.SetTitle("Abrir Panel...")
			return
		}

		lastPaused.Store(snap.ProtectionPaused)
		srvVer := ""
		if len(snap.ServerStatus) > 0 {
			var parsed struct {
				ServerVersion string `json:"server_version"`
			}
			if json.Unmarshal(snap.ServerStatus, &parsed) == nil {
				srvVer = parsed.ServerVersion
			}
		}

		var nextIcon int32 = 1
		var tooltip, protTitle, pauseBtnTitle string
		switch {
		case snap.Isolated:
			nextIcon = 3
			tooltip = "Sentinel EDR - EQUIPO AISLADO de la red"
			protTitle = "Protección: EQUIPO AISLADO"
			pauseBtnTitle = "Pausar Protección (Contraseña)..."
		case snap.ProtectionPaused:
			nextIcon = 2
			untilStr := time.Unix(snap.PausedUntil, 0).Format("15:04")
			tooltip = fmt.Sprintf("Sentinel EDR - Protección PAUSADA (hasta %s)", untilStr)
			protTitle = fmt.Sprintf("Protección: PAUSADA (hasta %s)", untilStr)
			pauseBtnTitle = "Reanudar Protección Ahora"
		case !snap.Connected:
			nextIcon = 2
			tooltip = "Sentinel EDR - Sin conexión con servidor (protección local activa)"
			protTitle = fmt.Sprintf("Protección: Local Activa (%d reglas)", snap.YARARuleCount)
			pauseBtnTitle = "Pausar Protección (Contraseña)..."
		default:
			nextIcon = 1
			tooltip = fmt.Sprintf("Sentinel EDR - Protegido y Conectado (%d reglas)", snap.YARARuleCount)
			modeLabel := "Auto-Cuarentena"
			if snap.PreventionMode == "strict_containment" {
				modeLabel = "Contención Estricta"
			} else if snap.PreventionMode == "detect_only" {
				modeLabel = "Solo Detectar"
			}
			protTitle = fmt.Sprintf("Protección: Activa (%s)", modeLabel)
			pauseBtnTitle = "Pausar Protección (Contraseña)..."
		}

		serverTitle := "Servidor: Desconectado"
		if snap.Connected {
			rtt := ""
			if snap.LastHeartbeatRTTMs > 0 {
				rtt = fmt.Sprintf(" (%d ms)", snap.LastHeartbeatRTTMs)
			}
			ver := ""
			if srvVer != "" {
				ver = " • v" + srvVer
			}
			serverTitle = "Servidor: Conectado" + rtt + ver
		}

		sigTime := "pendiente"
		if snap.YARALastSync > 0 {
			sigTime = time.Unix(snap.YARALastSync, 0).Format("15:04")
		}
		agentVer := snap.Version
		if agentVer == "" {
			agentVer = version
		}
		// If the background agent updated to a newer version while this tray
		// helper is still running the old binary, exit cleanly so Windows
		// releases the file lock and the new agent can start its own --tray.
		if snap.Version != "" && version != "" && version != "dev" && snap.Version != version {
			log.Printf("tray: agent upgraded %s -> %s; exiting old tray helper", version, snap.Version)
			systray.Quit()
			return
		}
		verPart := "v" + agentVer
		if snap.UpdateAvailable && snap.LatestVersion != "" {
			verPart = fmt.Sprintf("v%s (Nueva: %s)", agentVer, snap.LatestVersion)
		}

		systray.SetTooltip(tooltip)
		if iconState.Swap(nextIcon) != nextIcon {
			switch nextIcon {
			case 3:
				if len(trayIconDanger) > 0 {
					systray.SetIcon(trayIconDanger)
				}
			case 2:
				if len(trayIconWarning) > 0 {
					systray.SetIcon(trayIconWarning)
				}
			default:
				if len(trayIconProtected) > 0 {
					systray.SetIcon(trayIconProtected)
				}
			}
		}

		t.ServerItem.SetTitle(serverTitle)
		t.ProtectionItem.SetTitle(protTitle)
		t.LastUpdateItem.SetTitle(fmt.Sprintf("Última act.: Firmas %s | %s", sigTime, verPart))
		t.MetricsItem.SetTitle(fmt.Sprintf("Eventos: %s | Uptime: %s", formatNumber(snap.EventsSent), snap.Uptime))
		if snap.HostID != "" {
			t.AgentIDItem.SetTitle("Agent ID: " + snap.HostID)
		}
		t.DetectionsItem.SetTitle(fmt.Sprintf("Historial de Amenazas (%d)...", snap.DetectionsCount))
		t.QuarantineItem.SetTitle(fmt.Sprintf("Cuarentena (%d archivos)...", snap.QuarantineCount))
		t.PauseResumeItem.SetTitle(pauseBtnTitle)
	}

	onReady := func() {
		systray.SetTitle("Sentinel EDR")
		systray.SetTooltip("Sentinel EDR - Inicializando")
		if custom := loadCustomTrayIcon(); len(custom) > 0 {
			systray.SetIcon(custom)
		} else if len(trayIconWarning) > 0 {
			systray.SetIcon(trayIconWarning)
		}

		t := &AgentTrayUI{
			OpenPanelItem:  systray.AddMenuItem("Abrir Panel Sentinel EDR", "Abrir consola local de estado, firmas y cuarentena"),
			ServerItem:     systray.AddMenuItem("Servidor: Conectando...", "Estado de conexión con el servidor"),
			ProtectionItem: systray.AddMenuItem("Protección: Iniciando...", "Estado de la protección local"),
			LastUpdateItem: systray.AddMenuItem("Última act.: pendiente | v"+version, "Última sincronización de firmas y versión"),
			MetricsItem:    systray.AddMenuItem("Eventos: 0 | Uptime: 0s", "Telemetría local del agente"),
			AgentIDItem:    systray.AddMenuItem("Agent ID: ...", "Identificador del agente"),
		}
		t.ServerItem.Disable()
		t.ProtectionItem.Disable()
		t.LastUpdateItem.Disable()
		t.MetricsItem.Disable()
		t.AgentIDItem.Disable()

		systray.AddSeparator()
		t.DetectionsItem = systray.AddMenuItem("Historial de Amenazas (0)...", "Ver detecciones y alertas de este equipo")
		t.QuarantineItem = systray.AddMenuItem("Cuarentena (0 archivos)...", "Ver y restaurar archivos en cuarentena")

		systray.AddSeparator()
		t.PauseResumeItem = systray.AddMenuItem("Pausar Protección (Contraseña)...", "Pausar temporalmente o reanudar la protección")
		t.SyncRulesItem = systray.AddMenuItem("Sincronizar Firmas YARA", "Descargar últimas firmas del servidor")
		t.CheckUpdItem = systray.AddMenuItem("Buscar Actualización", "Comprobar nueva versión del agente")

		systray.AddSeparator()
		quitItem := systray.AddMenuItem("Ocultar icono", "Cierra solo el icono de bandeja (el agente sigue protegiendo)")

		mu.Lock()
		tray = t
		mu.Unlock()

		go updateUI()
		go func() {
			ticker := time.NewTicker(3 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopCh:
					return
				case <-ticker.C:
					updateUI()
				}
			}
		}()

		go func() {
			for {
				select {
				case <-stopCh:
					return
				case <-t.OpenPanelItem.ClickedCh:
					openLocalURL(baseURL + "#status")
				case <-t.DetectionsItem.ClickedCh:
					openLocalURL(baseURL + "#detections")
				case <-t.QuarantineItem.ClickedCh:
					openLocalURL(baseURL + "#quarantine")
				case <-t.PauseResumeItem.ClickedCh:
					if lastPaused.Load() {
						go func() {
							postSafeUI("/local/api/protection/resume", nil)
							updateUI()
						}()
					} else {
						openLocalURL(baseURL + "#pause")
					}
				case <-t.SyncRulesItem.ClickedCh:
					go func() {
						postSafeUI("/local/api/signatures/sync", nil)
						updateUI()
					}()
				case <-t.CheckUpdItem.ClickedCh:
					go func() {
						postSafeUI("/local/api/update/check", []byte(`{"apply":false}`))
						updateUI()
					}()
				case <-quitItem.ClickedCh:
					systray.Quit()
					return
				}
			}
		}()
	}

	onExit := func() {
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
	}

	systray.Run(onReady, onExit)
}
