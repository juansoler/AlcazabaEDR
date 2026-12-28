//go:build windows || linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"fyne.io/systray"
)

var (
	trayMu              sync.Mutex
	agentTray           *AgentTrayUI
	lastTrayCountUpdate atomic.Int64
	lastTrayIconState   atomic.Int32 // 0=unset, 1=protected, 2=warning, 3=danger
	trayActive          atomic.Bool
)

type AgentTrayUI struct {
	OpenPanelItem   *systray.MenuItem
	ServerItem      *systray.MenuItem
	ProtectionItem  *systray.MenuItem
	LastUpdateItem  *systray.MenuItem
	MetricsItem     *systray.MenuItem
	AgentIDItem     *systray.MenuItem
	DetectionsItem  *systray.MenuItem
	QuarantineItem  *systray.MenuItem
	PauseResumeItem *systray.MenuItem
	SyncRulesItem   *systray.MenuItem
	CheckUpdItem    *systray.MenuItem
}

// startAgentTray initializes the cross-platform system tray on desktop sessions.
func startAgentTray() {
	initTrayIcons()
	trayActive.Store(true)
	go systray.Run(onSystrayReady, onSystrayExit)
	time.Sleep(500 * time.Millisecond)
}

func stopAgentTray() {
	if trayActive.Load() {
		systray.Quit()
	}
}

func desktopTrayHooks() agentHooks {
	return agentHooks{
		onConnected: updateTrayConnected,
		onStatus:    updateTrayStatus,
		onAgentID:   updateTrayAgentID,
		onEventSent: updateTrayEventCount,
		onRefresh:   refreshTraySummary,
	}
}

func localPanelURL(fragment string) string {
	uiURL := globalState.Snapshot().LocalUIURL
	if uiURL == "" {
		uiURL = "http://" + defaultLocalUIAddr
	}
	if fragment != "" {
		return uiURL + "#" + fragment
	}
	return uiURL
}

func onSystrayReady() {
	initTrayIcons()
	systray.SetTitle("Sentinel EDR")
	systray.SetTooltip("Sentinel EDR Agent - Inicializando")

	if custom := loadCustomTrayIcon(); len(custom) > 0 {
		systray.SetIcon(custom)
	} else if len(trayIconWarning) > 0 {
		systray.SetIcon(trayIconWarning)
	}

	tray := &AgentTrayUI{
		OpenPanelItem:  systray.AddMenuItem("Abrir Panel Sentinel EDR", "Abrir consola local de estado, firmas y cuarentena"),
		ServerItem:     systray.AddMenuItem("Servidor: Conectando...", "Estado de conexión con el servidor"),
		ProtectionItem: systray.AddMenuItem("Protección: Iniciando...", "Estado de la protección local"),
		LastUpdateItem: systray.AddMenuItem("Última act.: pendiente | v"+version, "Última sincronización de firmas y versión"),
		MetricsItem:    systray.AddMenuItem("Eventos: 0 | Uptime: 0s", "Telemetría local del agente"),
		AgentIDItem:    systray.AddMenuItem("Agent ID: ...", "Identificador del agente"),
	}
	tray.ServerItem.Disable()
	tray.ProtectionItem.Disable()
	tray.LastUpdateItem.Disable()
	tray.MetricsItem.Disable()
	tray.AgentIDItem.Disable()

	systray.AddSeparator()
	tray.DetectionsItem = systray.AddMenuItem("Historial de Amenazas (0)...", "Ver detecciones y alertas de este equipo")
	tray.QuarantineItem = systray.AddMenuItem("Cuarentena (0 archivos)...", "Ver y restaurar archivos en cuarentena")

	systray.AddSeparator()
	tray.PauseResumeItem = systray.AddMenuItem("Pausar Protección (Contraseña)...", "Pausar temporalmente o reanudar la protección")
	tray.SyncRulesItem = systray.AddMenuItem("Sincronizar Firmas YARA", "Descargar últimas firmas del servidor")
	tray.CheckUpdItem = systray.AddMenuItem("Buscar Actualización", "Comprobar nueva versión del agente")

	systray.AddSeparator()
	quitItem := systray.AddMenuItem("Salir", "Cerrar agente")

	trayMu.Lock()
	agentTray = tray
	trayMu.Unlock()

	// Periodic refresh keeps pause countdown, uptime, and server status fresh.
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if !trayActive.Load() {
				return
			}
			refreshTraySummary()
		}
	}()

	go func() {
		for {
			select {
			case <-tray.OpenPanelItem.ClickedCh:
				openLocalURL(localPanelURL("status"))
			case <-tray.DetectionsItem.ClickedCh:
				openLocalURL(localPanelURL("detections"))
			case <-tray.QuarantineItem.ClickedCh:
				openLocalURL(localPanelURL("quarantine"))
			case <-tray.PauseResumeItem.ClickedCh:
				if globalState.IsProtectionPaused() {
					globalState.ResumeProtection()
					globalState.AddDetection(LocalDetection{
						Severity:    "info",
						Source:      "local_admin",
						RuleID:      "local/protection_resumed",
						Title:       "Protección reanudada",
						Description: "Protección local reactivada desde la barra de estado",
						Status:      "mitigated",
					})
					refreshTraySummary()
				} else {
					openLocalURL(localPanelURL("pause"))
				}
			case <-tray.SyncRulesItem.ClickedCh:
				go func() {
					_, _, _ = syncSignaturesNow(context.Background(), resolvedHTTPURL(), os.Getenv("SENTINEL_API_KEY"))
					refreshTraySummary()
				}()
			case <-tray.CheckUpdItem.ClickedCh:
				go func() {
					_, _, _ = checkAndApplyUpdate(context.Background(), &http.Client{Timeout: 60 * time.Second}, resolvedHTTPURL(), os.Getenv("SENTINEL_API_KEY"), version, false, true)
					refreshTraySummary()
				}()
			case <-quitItem.ClickedCh:
				trayActive.Store(false)
				systray.Quit()
				os.Exit(0)
			}
		}
	}()
	refreshTraySummary()
	log.Println("Systray initialized")
}

func onSystrayExit() {
	trayActive.Store(false)
	log.Println("Systray exiting")
}

func withTray(f func(tray *AgentTrayUI)) {
	trayMu.Lock()
	tray := agentTray
	trayMu.Unlock()
	if tray != nil {
		f(tray)
	}
}

func notifyTrayRefresh() {
	if trayActive.Load() {
		refreshTraySummary()
	}
}

func updateTrayConnected(bool) {
	refreshTraySummary()
}

func updateTrayStatus(string) {
	refreshTraySummary()
}

func updateTrayAgentID(id string) {
	withTray(func(tray *AgentTrayUI) {
		tray.AgentIDItem.SetTitle("Agent ID: " + id)
	})
}

func updateTrayEventCount() {
	now := time.Now().Unix()
	if last := lastTrayCountUpdate.Load(); now == last {
		return
	}
	lastTrayCountUpdate.Store(now)
	refreshTraySummary()
}

func refreshTraySummary() {
	snap := globalState.Snapshot()
	srvVer := ""
	if len(snap.ServerStatus) > 0 {
		var parsed struct {
			ServerVersion string `json:"server_version"`
		}
		if json.Unmarshal(snap.ServerStatus, &parsed) == nil {
			srvVer = parsed.ServerVersion
		}
	}

	var iconState int32 = 1 // protected
	var tooltip string
	var protTitle string
	var pauseBtnTitle string

	switch {
	case snap.Isolated:
		iconState = 3 // danger
		tooltip = "Sentinel EDR - EQUIPO AISLADO de la red"
		protTitle = "Protección: EQUIPO AISLADO"
		pauseBtnTitle = "Pausar Protección (Contraseña)..."
	case snap.ProtectionPaused:
		iconState = 2 // warning
		untilStr := time.Unix(snap.PausedUntil, 0).Format("15:04")
		tooltip = fmt.Sprintf("Sentinel EDR - Protección PAUSADA (hasta %s)", untilStr)
		protTitle = fmt.Sprintf("Protección: PAUSADA (hasta %s)", untilStr)
		pauseBtnTitle = "Reanudar Protección Ahora"
	case !snap.Connected:
		iconState = 2 // warning
		tooltip = "Sentinel EDR - Sin conexión con servidor (protección local activa)"
		protTitle = fmt.Sprintf("Protección: Local Activa (%d reglas)", snap.YARARuleCount)
		pauseBtnTitle = "Pausar Protección (Contraseña)..."
	default:
		iconState = 1 // protected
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
	verPart := "v" + version
	if snap.UpdateAvailable && snap.LatestVersion != "" {
		verPart = fmt.Sprintf("v%s (Nueva: %s)", version, snap.LatestVersion)
	}
	lastUpdateTitle := fmt.Sprintf("Última act.: Firmas %s | %s", sigTime, verPart)
	metricsTitle := fmt.Sprintf("Eventos: %s | Uptime: %s", formatNumber(snap.EventsSent), snap.Uptime)

	withTray(func(tray *AgentTrayUI) {
		systray.SetTooltip(tooltip)
		if lastTrayIconState.Swap(iconState) != iconState {
			switch iconState {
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
		tray.ServerItem.SetTitle(serverTitle)
		tray.ProtectionItem.SetTitle(protTitle)
		tray.LastUpdateItem.SetTitle(lastUpdateTitle)
		tray.MetricsItem.SetTitle(metricsTitle)
		tray.DetectionsItem.SetTitle(fmt.Sprintf("Historial de Amenazas (%d)...", snap.DetectionsCount))
		tray.QuarantineItem.SetTitle(fmt.Sprintf("Cuarentena (%d archivos)...", snap.QuarantineCount))
		tray.PauseResumeItem.SetTitle(pauseBtnTitle)
	})
}

func formatNumber(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fK", float64(n)/1_000)
	default:
		return strconv.FormatInt(n, 10)
	}
}
