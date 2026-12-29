package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/storage/postgres"
)

const (
	endpointAuthSettingKey = "endpoint_override_password"
	defaultMaxPauseMinutes = 60
	minMaxPauseMinutes     = 5
	maxMaxPauseMinutes     = 1440
	minEndpointPasswordLen = 6
)

// EndpointAuthRecord is the persisted form of the endpoint override password.
// Only the bcrypt hash is stored; plaintext passwords are never saved or logged.
type EndpointAuthRecord struct {
	PasswordHash    string `json:"password_hash"`
	MaxPauseMinutes int    `json:"max_pause_minutes"`
	UpdatedAt       int64  `json:"updated_at"`
	UpdatedBy       string `json:"updated_by"`
}

// EndpointAuthStatus is the safe API view returned to the Admin Panel.
// It never includes the hash or plaintext password.
type EndpointAuthStatus struct {
	Configured      bool   `json:"configured"`
	MaxPauseMinutes int    `json:"max_pause_minutes"`
	UpdatedAt       int64  `json:"updated_at"`
	UpdatedBy       string `json:"updated_by"`
	StorageMode     string `json:"storage_mode"` // "postgres" | "file"
}

// EndpointAuthManager manages the admin-configured endpoint override password
// used by desktop users to pause protection or restore quarantined items.
type EndpointAuthManager struct {
	mu            sync.RWMutex
	record        EndpointAuthRecord
	pg            *postgres.Client
	filePath      string
	streamManager *AgentStreamManager
}

// NewEndpointAuthManager loads the persisted endpoint override password from
// PostgreSQL (when available) or from dataDir/endpoint_override.json. If nothing
// is persisted and SENTINEL_ENDPOINT_PASSWORD is set, it hashes it in memory as
// the initial configuration.
func NewEndpointAuthManager(ctx context.Context, pg *postgres.Client, dataDir string, streamManager *AgentStreamManager) *EndpointAuthManager {
	m := &EndpointAuthManager{
		pg:            pg,
		filePath:      filepath.Join(dataDir, "endpoint_override.json"),
		streamManager: streamManager,
		record: EndpointAuthRecord{
			MaxPauseMinutes: defaultMaxPauseMinutes,
		},
	}

	loaded := false
	if pg != nil {
		raw, found, err := pg.GetSetting(ctx, endpointAuthSettingKey)
		if err != nil {
			log.Printf("WARNING: could not load endpoint override password from PostgreSQL: %v", err)
		} else if found {
			var rec EndpointAuthRecord
			if err := json.Unmarshal([]byte(raw), &rec); err != nil {
				log.Printf("WARNING: invalid endpoint override password JSON in PostgreSQL: %v", err)
			} else {
				rec.MaxPauseMinutes = normalizeMaxPauseMinutes(rec.MaxPauseMinutes)
				m.record = rec
				loaded = true
				log.Println("Endpoint override password loaded from PostgreSQL")
			}
		}
	} else if dataDir != "" {
		if raw, err := os.ReadFile(m.filePath); err == nil {
			var rec EndpointAuthRecord
			if err := json.Unmarshal(raw, &rec); err == nil {
				rec.MaxPauseMinutes = normalizeMaxPauseMinutes(rec.MaxPauseMinutes)
				m.record = rec
				loaded = true
				log.Println("Endpoint override password loaded from file")
			}
		}
	}

	if !loaded {
		if envPw := strings.TrimSpace(os.Getenv("SENTINEL_ENDPOINT_PASSWORD")); len(envPw) >= minEndpointPasswordLen {
			if hash, err := bcrypt.GenerateFromPassword([]byte(envPw), bcrypt.DefaultCost); err == nil {
				m.record = EndpointAuthRecord{
					PasswordHash:    string(hash),
					MaxPauseMinutes: defaultMaxPauseMinutes,
					UpdatedAt:       time.Now().Unix(),
					UpdatedBy:       "env",
				}
				log.Println("Endpoint override password initialized from SENTINEL_ENDPOINT_PASSWORD")
			}
		}
	}

	return m
}

func normalizeMaxPauseMinutes(minutes int) int {
	if minutes <= 0 {
		return defaultMaxPauseMinutes
	}
	if minutes < minMaxPauseMinutes {
		return minMaxPauseMinutes
	}
	if minutes > maxMaxPauseMinutes {
		return maxMaxPauseMinutes
	}
	return minutes
}

// IsConfigured reports whether an override password is currently configured.
func (m *EndpointAuthManager) IsConfigured() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.record.PasswordHash != ""
}

// Status returns the safe public view of the endpoint auth configuration.
func (m *EndpointAuthManager) Status() EndpointAuthStatus {
	storageMode := "file"
	if m.pg != nil {
		storageMode = "postgres"
	}
	m.mu.RLock()
	rec := m.record
	m.mu.RUnlock()
	return EndpointAuthStatus{
		Configured:      rec.PasswordHash != "",
		MaxPauseMinutes: normalizeMaxPauseMinutes(rec.MaxPauseMinutes),
		UpdatedAt:       rec.UpdatedAt,
		UpdatedBy:       rec.UpdatedBy,
		StorageMode:     storageMode,
	}
}

func (m *EndpointAuthManager) persist(ctx context.Context, rec EndpointAuthRecord) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal endpoint auth record: %w", err)
	}
	if m.pg != nil {
		if err := m.pg.UpsertSetting(ctx, endpointAuthSettingKey, string(raw)); err != nil {
			return fmt.Errorf("save endpoint auth setting to PostgreSQL: %w", err)
		}
		return nil
	}
	if m.filePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.filePath), 0o700); err != nil {
		return fmt.Errorf("create endpoint auth dir: %w", err)
	}
	if err := os.WriteFile(m.filePath, raw, 0o600); err != nil {
		return fmt.Errorf("write endpoint auth file: %w", err)
	}
	return nil
}

// SetPassword hashes and stores the new override password and pushes it to all
// currently connected agents.
func (m *EndpointAuthManager) SetPassword(ctx context.Context, password string, maxPauseMinutes int, actor string) (EndpointAuthStatus, int, error) {
	trimmed := strings.TrimSpace(password)
	if len(trimmed) < minEndpointPasswordLen {
		return EndpointAuthStatus{}, 0, fmt.Errorf("la contraseña debe tener al menos %d caracteres", minEndpointPasswordLen)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(trimmed), bcrypt.DefaultCost)
	if err != nil {
		return EndpointAuthStatus{}, 0, fmt.Errorf("hash endpoint password: %w", err)
	}

	rec := EndpointAuthRecord{
		PasswordHash:    string(hash),
		MaxPauseMinutes: normalizeMaxPauseMinutes(maxPauseMinutes),
		UpdatedAt:       time.Now().Unix(),
		UpdatedBy:       actor,
	}
	if err := m.persist(ctx, rec); err != nil {
		return EndpointAuthStatus{}, 0, err
	}

	m.mu.Lock()
	m.record = rec
	m.mu.Unlock()

	pushed := m.syncAllAgents(rec)
	log.Printf("Endpoint override password updated by %s (max_pause=%dm, pushed=%d agents)", actor, rec.MaxPauseMinutes, pushed)
	return m.Status(), pushed, nil
}

// ClearPassword removes the configured override password and notifies all
// currently connected agents.
func (m *EndpointAuthManager) ClearPassword(ctx context.Context, actor string) (EndpointAuthStatus, int, error) {
	m.mu.RLock()
	maxPause := normalizeMaxPauseMinutes(m.record.MaxPauseMinutes)
	m.mu.RUnlock()

	rec := EndpointAuthRecord{
		PasswordHash:    "",
		MaxPauseMinutes: maxPause,
		UpdatedAt:       time.Now().Unix(),
		UpdatedBy:       actor,
	}
	if err := m.persist(ctx, rec); err != nil {
		return EndpointAuthStatus{}, 0, err
	}

	m.mu.Lock()
	m.record = rec
	m.mu.Unlock()

	pushed := m.syncAllAgents(rec)
	log.Printf("Endpoint override password cleared by %s (pushed=%d agents)", actor, pushed)
	return m.Status(), pushed, nil
}

func (m *EndpointAuthManager) buildAction(hostID string, rec EndpointAuthRecord) (*pb.Action, error) {
	raw, err := json.Marshal(actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		EndpointAuthSync: &common.EndpointAuthSyncPayload{
			PasswordHash:    rec.PasswordHash,
			MaxPauseMinutes: normalizeMaxPauseMinutes(rec.MaxPauseMinutes),
			UpdatedAt:       rec.UpdatedAt,
		},
	})
	if err != nil {
		return nil, err
	}
	return &pb.Action{
		ActionId:   fmt.Sprintf("authsync_%d", time.Now().UnixNano()),
		ActionType: "sync_endpoint_auth",
		Parameters: raw,
		Reason:     "Sync admin endpoint override password policy",
	}, nil
}

func (m *EndpointAuthManager) syncAllAgents(rec EndpointAuthRecord) int {
	if m.streamManager == nil {
		return 0
	}
	pushed := 0
	for _, hostID := range m.streamManager.ConnectedHosts() {
		action, err := m.buildAction(hostID, rec)
		if err != nil {
			continue
		}
		if err := m.streamManager.SendAction(hostID, action); err == nil {
			pushed++
		}
	}
	return pushed
}

// SyncHost pushes the current override password policy to a single connected agent.
func (m *EndpointAuthManager) SyncHost(hostID string) {
	if m == nil || m.streamManager == nil || hostID == "" {
		return
	}
	m.mu.RLock()
	rec := m.record
	m.mu.RUnlock()

	action, err := m.buildAction(hostID, rec)
	if err != nil {
		return
	}
	if err := m.streamManager.SendAction(hostID, action); err != nil {
		log.Printf("endpoint-auth: could not sync policy to %s: %v", hostID, err)
	}
}

// VerifyPassword checks a plaintext password against the stored bcrypt hash.
func (m *EndpointAuthManager) VerifyPassword(password string) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	hash := m.record.PasswordHash
	m.mu.RUnlock()
	if hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func registerEndpointPasswordRoutes(api *gin.RouterGroup, server *Server) {
	if server == nil || server.endpointAuth == nil {
		return
	}
	mgr := server.endpointAuth

	api.GET("/settings/endpoint-password", func(c *gin.Context) {
		c.JSON(http.StatusOK, mgr.Status())
	})

	api.PUT("/settings/endpoint-password", requireAdmin(), func(c *gin.Context) {
		var req struct {
			Password        string `json:"password"`
			MaxPauseMinutes int    `json:"max_pause_minutes"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		status, pushed, err := mgr.SetPassword(c.Request.Context(), req.Password, req.MaxPauseMinutes, c.ClientIP())
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, context.Canceled) {
				code = http.StatusRequestTimeout
			} else if strings.Contains(err.Error(), "al menos") {
				code = http.StatusBadRequest
			}
			c.JSON(code, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"configured":        status.Configured,
			"max_pause_minutes": status.MaxPauseMinutes,
			"updated_at":        status.UpdatedAt,
			"updated_by":        status.UpdatedBy,
			"storage_mode":      status.StorageMode,
			"pushed_agents":     pushed,
		})
	})

	api.DELETE("/settings/endpoint-password", requireAdmin(), func(c *gin.Context) {
		status, pushed, err := mgr.ClearPassword(c.Request.Context(), c.ClientIP())
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"configured":        status.Configured,
			"max_pause_minutes": status.MaxPauseMinutes,
			"updated_at":        status.UpdatedAt,
			"updated_by":        status.UpdatedBy,
			"storage_mode":      status.StorageMode,
			"pushed_agents":     pushed,
		})
	})
}
