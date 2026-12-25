package maintenance

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
	"sentinel/pkg/server/storage/postgres"
)

// Manager manages maintenance windows ("preavisos") using PostgreSQL when
// available and a local JSON file fallback in dev mode.
type Manager struct {
	mu      sync.RWMutex
	pg      *postgres.Client
	path    string
	windows map[string]common.MaintenanceWindow
}

// NewManager initializes a maintenance window manager, loading existing state
// from PostgreSQL or dataDir/maintenance_windows.json.
func NewManager(pg *postgres.Client, dataDir string) *Manager {
	m := &Manager{
		pg:      pg,
		path:    filepath.Join(dataDir, "maintenance_windows.json"),
		windows: make(map[string]common.MaintenanceWindow),
	}
	m.loadInitial()
	return m
}

func (m *Manager) loadInitial() {
	if m.pg != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if list, err := m.pg.ListMaintenanceWindows(ctx, "", false); err == nil {
			m.mu.Lock()
			for _, w := range list {
				m.windows[w.ID] = w
			}
			m.mu.Unlock()
			return
		}
	}
	raw, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var list []common.MaintenanceWindow
	if json.Unmarshal(raw, &list) == nil {
		m.mu.Lock()
		for _, w := range list {
			if w.ID != "" {
				m.windows[w.ID] = w
			}
		}
		m.mu.Unlock()
	}
}

func (m *Manager) saveFileLocked() error {
	if m.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o755); err != nil {
		return err
	}
	list := make([]common.MaintenanceWindow, 0, len(m.windows))
	for _, w := range m.windows {
		list = append(list, w)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt > list[j].CreatedAt })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.path, raw, 0o644)
}

// Create validates, persists, and returns a new maintenance window.
func (m *Manager) Create(ctx context.Context, w common.MaintenanceWindow) (common.MaintenanceWindow, error) {
	w.HostID = strings.TrimSpace(w.HostID)
	if w.HostID == "" {
		w.HostID = "*"
	}
	w.Name = strings.TrimSpace(w.Name)
	w.ProcessPath = strings.TrimSpace(w.ProcessPath)
	if w.Name == "" || w.ProcessPath == "" {
		return common.MaintenanceWindow{}, errors.New("name and process_path are required")
	}
	if strings.TrimSpace(w.CronExpr) == "" {
		if w.StartsAt <= 0 || w.EndsAt <= w.StartsAt {
			return common.MaintenanceWindow{}, errors.New("valid starts_at and ends_at (or cron_expr + duration_minutes) are required")
		}
	} else if w.DurationMinutes <= 0 {
		return common.MaintenanceWindow{}, errors.New("duration_minutes must be > 0 when cron_expr is set")
	}

	if w.ID == "" {
		buf := make([]byte, 8)
		_, _ = rand.Read(buf)
		w.ID = "mw_" + hex.EncodeToString(buf)
	}
	w.CreatedAt = time.Now().Unix()
	w.Enabled = true
	w.RevokedAt = 0
	w.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(w.ExpectedSHA256))
	if w.CreatedBy == "" {
		w.CreatedBy = "operator"
	}

	if m.pg != nil {
		if err := m.pg.UpsertMaintenanceWindow(ctx, w); err != nil {
			return common.MaintenanceWindow{}, err
		}
	}

	m.mu.Lock()
	m.windows[w.ID] = w
	err := m.saveFileLocked()
	m.mu.Unlock()
	if err != nil && m.pg == nil {
		return common.MaintenanceWindow{}, err
	}
	return w, nil
}

// List returns maintenance windows filtered by optional hostID and activeOnly.
func (m *Manager) List(hostID string, activeOnly bool) []common.MaintenanceWindow {
	now := time.Now().Unix()
	m.mu.RLock()
	defer m.mu.RUnlock()

	var out []common.MaintenanceWindow
	for _, w := range m.windows {
		if hostID != "" && w.HostID != "*" && !strings.EqualFold(w.HostID, hostID) {
			continue
		}
		if activeOnly {
			if !w.Enabled || w.RevokedAt > 0 {
				continue
			}
			if strings.TrimSpace(w.CronExpr) == "" && w.EndsAt < now {
				continue
			}
		}
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

// Revoke disables and marks a maintenance window as revoked.
func (m *Manager) Revoke(ctx context.Context, id string) (common.MaintenanceWindow, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return common.MaintenanceWindow{}, errors.New("missing maintenance window id")
	}
	m.mu.Lock()
	w, ok := m.windows[id]
	if !ok {
		m.mu.Unlock()
		return common.MaintenanceWindow{}, fmt.Errorf("maintenance window %q not found", id)
	}
	w.Enabled = false
	w.RevokedAt = time.Now().Unix()
	m.windows[id] = w
	_ = m.saveFileLocked()
	m.mu.Unlock()

	if m.pg != nil {
		if err := m.pg.RevokeMaintenanceWindow(ctx, id); err != nil {
			return common.MaintenanceWindow{}, err
		}
	}
	return w, nil
}

// MatchForHost checks whether any active window matches WindowMatchInput.
func (m *Manager) MatchForHost(in common.WindowMatchInput) (*common.MaintenanceWindow, bool) {
	active := m.List(in.HostID, true)
	return common.MatchMaintenanceWindow(active, in)
}

// MatchActiveForHost checks whether any active maintenance window for hostID
// allows the given host-level CPU and disk I/O load.
func (m *Manager) MatchActiveForHost(hostID string, now time.Time, cpuPct, diskMBps float64) (*common.MaintenanceWindow, bool) {
	active := m.List(hostID, true)
	return common.MatchHostMaintenanceWindow(active, hostID, now, cpuPct, diskMBps)
}

// BuildSignedSyncPayload builds the host-scoped payload (including "*" windows)
// and signs it with Ed25519 when privKeyHex is non-empty.
func (m *Manager) BuildSignedSyncPayload(hostID, privKeyHex string) (*common.MaintenanceSyncPayload, error) {
	payload := &common.MaintenanceSyncPayload{
		Windows:  m.List(hostID, true),
		IssuedAt: time.Now().Unix(),
	}
	if strings.TrimSpace(privKeyHex) != "" {
		if err := common.SignMaintenancePayload(privKeyHex, payload); err != nil {
			return nil, err
		}
	}
	return payload, nil
}
