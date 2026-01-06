//go:build windows
// +build windows

package systray

import (
	"log"

	"github.com/getlantern/systray"
)

var (
	connectedItem *systray.MenuItem
	statusItem    *systray.MenuItem
	agentIDItem   *systray.MenuItem
	eventsItem    *systray.MenuItem
	versionItem   *systray.MenuItem
	onQuitFunc    func()
)

type AgentTray struct {
	ConnectedItem *systray.MenuItem
	StatusItem    *systray.MenuItem
	AgentIDItem   *systray.MenuItem
	EventsItem    *systray.MenuItem
	VersionItem   *systray.MenuItem
}

func RunAgentTray(onReady func(*AgentTray), onQuit func()) {
	systray.Run(
		func() { onApplicationReady(onReady, onQuit) },
		onApplicationExit,
	)
}

func onApplicationReady(onReady func(*AgentTray), onQuit func()) {
	onQuitFunc = onQuit

	systray.SetTitle("Sentinel EDR")
	systray.SetTooltip("Sentinel EDR Agent - Connected")

	connectedItem = systray.AddMenuItem("🟢 Connected", "Connection status")
	connectedItem.Disable()

	systray.AddSeparator()

	statusItem = systray.AddMenuItem("Status: Running", "Agent status")
	statusItem.Disable()

	agentIDItem = systray.AddMenuItem("Agent ID: ...", "Agent identifier")
	agentIDItem.Disable()

	eventsItem = systray.AddMenuItem("Events sent: 0", "Event counter")
	eventsItem.Disable()

	systray.AddSeparator()

	versionItem = systray.AddMenuItem("Version: 1.0.0", "Agent version")
	versionItem.Disable()

	systray.AddSeparator()

	quitItem := systray.AddMenuItem("Quit", "Exit agent")
	go func() {
		<-quitItem.ClickedCh
		systray.Quit()
		if onQuit != nil {
			onQuit()
		}
	}()

	agentTray := &AgentTray{
		ConnectedItem: connectedItem,
		StatusItem:    statusItem,
		AgentIDItem:   agentIDItem,
		EventsItem:    eventsItem,
		VersionItem:   versionItem,
	}

	if onReady != nil {
		onReady(agentTray)
	}

	log.Println("Systray initialized")
}

func onApplicationExit() {
	log.Println("Systray exiting...")
}

func SetConnected(connected bool) {
	if connectedItem == nil {
		return
	}
	if connected {
		connectedItem.SetTitle("🟢 Connected")
		systray.SetTooltip("Sentinel EDR Agent - Connected")
	} else {
		connectedItem.SetTitle("🔴 Disconnected")
		systray.SetTooltip("Sentinel EDR Agent - Disconnected")
	}
}

func SetStatus(status string) {
	if statusItem == nil {
		return
	}
	statusItem.SetTitle("Status: " + status)
}

func SetAgentID(id string) {
	if agentIDItem == nil {
		return
	}
	agentIDItem.SetTitle("Agent ID: " + id)
}

func SetEventCount(count int64) {
	if eventsItem == nil {
		return
	}
	eventsItem.SetTitle("Events sent: " + formatNumber(count))
}

func SetVersion(version string) {
	if versionItem == nil {
		return
	}
	versionItem.SetTitle("Version: " + version)
}

func formatNumber(n int64) string {
	if n >= 1000000 {
		return formatFloat(float64(n)/1000000) + "M"
	}
	if n >= 1000 {
		return formatFloat(float64(n)/1000) + "K"
	}
	return string(rune('0' + n%10))
}

func formatFloat(f float64) string {
	if f >= 1000 {
		return "999+"
	}
	if f >= 100 {
		return string(rune('0'+int(f)/100)) + string(rune('0'+int(f)%100/10))
	}
	if f >= 10 {
		return string(rune('0' + int(f)/10))
	}
	return string(rune('0' + int(f)))
}
