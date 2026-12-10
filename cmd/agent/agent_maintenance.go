package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"sentinel/pkg/common"
)

type localMaintenanceStore struct {
	mu      sync.RWMutex
	windows []common.MaintenanceWindow
}

var maintenanceStore = &localMaintenanceStore{}

func initLocalMaintenanceWindows() {
	raw, err := os.ReadFile(filepath.Join(stateDirectory(), "maintenance_windows.json"))
	if err != nil {
		return
	}
	var windows []common.MaintenanceWindow
	if json.Unmarshal(raw, &windows) == nil {
		maintenanceStore.mu.Lock()
		maintenanceStore.windows = windows
		maintenanceStore.mu.Unlock()
	}
}

func applyMaintenanceSync(payload *common.MaintenanceSyncPayload) actionResult {
	if payload == nil {
		return actionFail("missing maintenance_sync payload")
	}
	if pubKey := strings.TrimSpace(os.Getenv("SENTINEL_VERIFY_PUBKEY")); pubKey != "" {
		if !common.VerifyMaintenancePayload(pubKey, payload) {
			return actionFail("maintenance window payload signature verification failed")
		}
	}

	maintenanceStore.mu.Lock()
	maintenanceStore.windows = append([]common.MaintenanceWindow(nil), payload.Windows...)
	maintenanceStore.mu.Unlock()

	path := filepath.Join(stateDirectory(), "maintenance_windows.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
		if raw, err := json.MarshalIndent(payload.Windows, "", "  "); err == nil {
			_ = os.WriteFile(path, raw, 0o644)
		}
	}
	log.Printf("maintenance: synced %d active window(s)", len(payload.Windows))
	return actionOK("synced %d maintenance window(s)", len(payload.Windows))
}

func matchActiveMaintenanceWindow(in common.WindowMatchInput) (*common.MaintenanceWindow, bool) {
	maintenanceStore.mu.RLock()
	windows := append([]common.MaintenanceWindow(nil), maintenanceStore.windows...)
	maintenanceStore.mu.RUnlock()
	return common.MatchMaintenanceWindow(windows, in)
}
