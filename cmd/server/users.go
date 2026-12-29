package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"sentinel/pkg/server/storage/postgres"
)

const (
	RoleAdmin   = "admin"
	RoleAnalyst = "analyst"
	RoleViewer  = "viewer"

	minUserPasswordLen = 8
	defaultSessionTTL  = 24 * time.Hour

	systemSetupSettingKey = "system_setup_config"
	authSecretSettingKey  = "auth_token_secret"

	loginRateLimitMax    = 10
	loginRateLimitWindow = 5 * time.Minute
)

var (
	usernameRegex         = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,64}$`)
	ErrAlreadyConfigured  = errors.New("el sistema ya ha sido configurado inicialmente")
	ErrInvalidCredentials = errors.New("usuario o contraseña incorrectos")
	ErrUserDisabled       = errors.New("usuario deshabilitado")
	ErrTooManyAttempts    = errors.New("demasiados intentos fallidos; espera unos minutos")
	ErrUserNotFound       = errors.New("usuario no encontrado")
	ErrUsernameExists     = errors.New("el nombre de usuario ya existe")
	ErrLastAdmin          = errors.New("debe existir al menos un administrador activo")
	ErrCannotModifySelf   = errors.New("no puedes realizar esta acción sobre tu propia cuenta")
	ErrInvalidToken       = errors.New("sesión inválida o expirada")
)

// IsValidRole checks whether a role string is one of the supported RBAC roles.
func IsValidRole(role string) bool {
	switch role {
	case RoleAdmin, RoleAnalyst, RoleViewer:
		return true
	default:
		return false
	}
}

// UserPublic is the JSON-safe representation returned by the HTTP API.
// It never contains password hashes or token version numbers.
type UserPublic struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Email       string     `json:"email"`
	Role        string     `json:"role"`
	Enabled     bool       `json:"enabled"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

func toUserPublic(u *postgres.UserRecord) UserPublic {
	return UserPublic{
		ID:          u.ID,
		Username:    u.Username,
		DisplayName: u.DisplayName,
		Email:       u.Email,
		Role:        u.Role,
		Enabled:     u.Enabled,
		CreatedAt:   u.CreatedAt,
		UpdatedAt:   u.UpdatedAt,
		LastLoginAt: u.LastLoginAt,
	}
}

// SystemSetupConfig stores non-secret instance metadata set during first-run setup.
type SystemSetupConfig struct {
	SetupCompleted   bool   `json:"setup_completed"`
	OrganizationName string `json:"organization_name"`
	SetupCompletedAt int64  `json:"setup_completed_at,omitempty"`
	SetupCompletedBy string `json:"setup_completed_by,omitempty"`
}

// SetupCompleteRequest is the payload for POST /api/v1/setup/complete.
type SetupCompleteRequest struct {
	Username               string                     `json:"username"`
	DisplayName            string                     `json:"display_name"`
	Email                  string                     `json:"email"`
	Password               string                     `json:"password"`
	OrganizationName       string                     `json:"organization_name"`
	PreventionMode         string                     `json:"prevention_mode"`
	EndpointPassword       string                     `json:"endpoint_password"`
	EndpointMaxPauseMinute int                        `json:"endpoint_max_pause_minutes"`
	ThreatIntel            *ThreatIntelSettingsUpdate `json:"threat_intel,omitempty"`
}

// CreateUserRequest is the payload for POST /api/v1/users.
type CreateUserRequest struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Role        string `json:"role"`
	Password    string `json:"password"`
}

// UpdateUserRequest is the payload for PUT /api/v1/users/:id.
type UpdateUserRequest struct {
	DisplayName *string `json:"display_name"`
	Email       *string `json:"email"`
	Role        *string `json:"role"`
	Enabled     *bool   `json:"enabled"`
}

type sessionTokenPayload struct {
	Sub  string `json:"sub"`
	Usr  string `json:"usr"`
	Role string `json:"role"`
	Ver  int    `json:"ver"`
	Iat  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
}

// UserManager manages user accounts, RBAC roles, signed session tokens,
// login rate limiting, and the first-run system setup state.
type UserManager struct {
	mu          sync.RWMutex
	setupMu     sync.Mutex
	pg          *postgres.Client
	dataDir     string
	usersFile   string
	setupFile   string
	secretFile  string
	tokenSecret []byte
	users       map[string]*postgres.UserRecord // file/memory fallback when pg == nil
	setupCfg    SystemSetupConfig

	rlMu     sync.Mutex
	attempts map[string][]time.Time
}

// NewUserManager loads persisted token secrets, setup state, and (when PostgreSQL
// is disabled) the JSON user store from dataDir.
func NewUserManager(ctx context.Context, pg *postgres.Client, dataDir string) *UserManager {
	m := &UserManager{
		pg:       pg,
		dataDir:  dataDir,
		users:    make(map[string]*postgres.UserRecord),
		attempts: make(map[string][]time.Time),
		setupCfg: SystemSetupConfig{
			OrganizationName: "Sentinel EDR",
		},
	}
	if dataDir != "" {
		m.usersFile = filepath.Join(dataDir, "users.json")
		m.setupFile = filepath.Join(dataDir, "system_setup.json")
		m.secretFile = filepath.Join(dataDir, "auth_secret.key")
	}

	m.tokenSecret = m.loadOrCreateTokenSecret(ctx)
	m.loadSetupConfig(ctx)
	if pg == nil {
		m.loadUsersFromFile()
	}
	return m
}

func (m *UserManager) loadOrCreateTokenSecret(ctx context.Context) []byte {
	if env := strings.TrimSpace(os.Getenv("SENTINEL_SESSION_SECRET")); env != "" {
		sum := sha256.Sum256([]byte(env))
		return sum[:]
	}

	if m.pg != nil {
		raw, found, err := m.pg.GetSetting(ctx, authSecretSettingKey)
		if err == nil && found {
			var decoded struct {
				Secret string `json:"secret"`
			}
			if json.Unmarshal([]byte(raw), &decoded) == nil {
				if b, err := hex.DecodeString(decoded.Secret); err == nil && len(b) >= 32 {
					return b
				}
			}
		}
	} else if m.secretFile != "" {
		if raw, err := os.ReadFile(m.secretFile); err == nil {
			if b, err := hex.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(b) >= 32 {
				return b
			}
		}
	}

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		log.Fatalf("Failed to generate auth session secret: %v", err)
	}
	hexSecret := hex.EncodeToString(secret)

	if m.pg != nil {
		payload, _ := json.Marshal(map[string]string{"secret": hexSecret})
		if err := m.pg.UpsertSetting(ctx, authSecretSettingKey, string(payload)); err != nil {
			log.Printf("WARNING: could not persist auth token secret to PostgreSQL: %v", err)
		}
	} else if m.secretFile != "" {
		if err := os.MkdirAll(filepath.Dir(m.secretFile), 0o700); err == nil {
			if err := os.WriteFile(m.secretFile, []byte(hexSecret), 0o600); err != nil {
				log.Printf("WARNING: could not persist auth token secret to %s: %v", m.secretFile, err)
			}
		}
	}
	return secret
}

func (m *UserManager) loadSetupConfig(ctx context.Context) {
	if m.pg != nil {
		raw, found, err := m.pg.GetSetting(ctx, systemSetupSettingKey)
		if err != nil {
			log.Printf("WARNING: could not load system setup config from PostgreSQL: %v", err)
			return
		}
		if found {
			var cfg SystemSetupConfig
			if json.Unmarshal([]byte(raw), &cfg) == nil {
				if cfg.OrganizationName == "" {
					cfg.OrganizationName = "Sentinel EDR"
				}
				m.setupCfg = cfg
			}
		}
		return
	}
	if m.setupFile != "" {
		if raw, err := os.ReadFile(m.setupFile); err == nil {
			var cfg SystemSetupConfig
			if json.Unmarshal(raw, &cfg) == nil {
				if cfg.OrganizationName == "" {
					cfg.OrganizationName = "Sentinel EDR"
				}
				m.setupCfg = cfg
			}
		}
	}
}

func (m *UserManager) persistSetupConfig(ctx context.Context, cfg SystemSetupConfig) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal setup config: %w", err)
	}
	if m.pg != nil {
		return m.pg.UpsertSetting(ctx, systemSetupSettingKey, string(raw))
	}
	if m.setupFile == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.setupFile), 0o700); err != nil {
		return err
	}
	return os.WriteFile(m.setupFile, raw, 0o600)
}

func (m *UserManager) loadUsersFromFile() {
	if m.usersFile == "" {
		return
	}
	raw, err := os.ReadFile(m.usersFile)
	if err != nil {
		return
	}
	var list []postgres.UserRecord
	if err := json.Unmarshal(raw, &list); err != nil {
		log.Printf("WARNING: invalid users file %s: %v", m.usersFile, err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range list {
		rec := list[i]
		m.users[rec.ID] = &rec
	}
}

func (m *UserManager) saveUsersToFileLocked() error {
	if m.usersFile == "" {
		return nil
	}
	list := make([]postgres.UserRecord, 0, len(m.users))
	for _, u := range m.users {
		list = append(list, *u)
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].CreatedAt.Equal(list[j].CreatedAt) {
			return list[i].CreatedAt.Before(list[j].CreatedAt)
		}
		return list[i].Username < list[j].Username
	})
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.usersFile), 0o700); err != nil {
		return err
	}
	return os.WriteFile(m.usersFile, raw, 0o600)
}

func generateUserID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "usr_" + hex.EncodeToString(buf), nil
}

func normalizeUsername(raw string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(raw))
	if !usernameRegex.MatchString(u) {
		return "", errors.New("el usuario debe tener entre 3 y 64 caracteres (solo letras, números, punto, guion y guion bajo)")
	}
	return u, nil
}

func validatePassword(pw string) error {
	if len(strings.TrimSpace(pw)) < minUserPasswordLen {
		return fmt.Errorf("la contraseña debe tener al menos %d caracteres", minUserPasswordLen)
	}
	return nil
}

// GetSetupConfig returns a copy of the current system setup metadata.
func (m *UserManager) GetSetupConfig() SystemSetupConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.setupCfg
}

// NeedsSetup returns true when no user accounts exist yet.
func (m *UserManager) NeedsSetup(ctx context.Context) (bool, error) {
	if m.pg != nil {
		count, err := m.pg.CountUsers(ctx)
		if err != nil {
			return false, err
		}
		return count == 0, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.users) == 0, nil
}

// CompleteSetup runs the one-time initial system configuration and creates the
// first administrator account. It refuses to run if any user already exists.
func (m *UserManager) CompleteSetup(ctx context.Context, req SetupCompleteRequest) (*postgres.UserRecord, string, time.Time, error) {
	m.setupMu.Lock()
	defer m.setupMu.Unlock()

	needs, err := m.NeedsSetup(ctx)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if !needs {
		return nil, "", time.Time{}, ErrAlreadyConfigured
	}

	username, err := normalizeUsername(req.Username)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if err := validatePassword(req.Password); err != nil {
		return nil, "", time.Time{}, err
	}
	orgName := strings.TrimSpace(req.OrganizationName)
	if orgName == "" {
		orgName = "Sentinel EDR"
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = "Administrador"
	}
	email := strings.TrimSpace(req.Email)

	hash, err := bcrypt.GenerateFromPassword([]byte(strings.TrimSpace(req.Password)), bcrypt.DefaultCost)
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("hash password: %w", err)
	}
	id, err := generateUserID()
	if err != nil {
		return nil, "", time.Time{}, err
	}
	now := time.Now().UTC()
	rec := postgres.UserRecord{
		ID:           id,
		Username:     username,
		DisplayName:  displayName,
		Email:        email,
		Role:         RoleAdmin,
		PasswordHash: string(hash),
		Enabled:      true,
		TokenVersion: 1,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastLoginAt:  &now,
	}

	if m.pg != nil {
		if err := m.pg.CreateUser(ctx, rec); err != nil {
			return nil, "", time.Time{}, err
		}
	} else {
		m.mu.Lock()
		copied := rec
		m.users[rec.ID] = &copied
		if err := m.saveUsersToFileLocked(); err != nil {
			delete(m.users, rec.ID)
			m.mu.Unlock()
			return nil, "", time.Time{}, err
		}
		m.mu.Unlock()
	}

	cfg := SystemSetupConfig{
		SetupCompleted:   true,
		OrganizationName: orgName,
		SetupCompletedAt: now.Unix(),
		SetupCompletedBy: username,
	}
	if err := m.persistSetupConfig(ctx, cfg); err != nil {
		log.Printf("WARNING: could not persist setup config: %v", err)
	}
	m.mu.Lock()
	m.setupCfg = cfg
	m.mu.Unlock()

	token, exp, err := m.IssueToken(&rec)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return &rec, token, exp, nil
}

// UpdateOrganizationName updates the instance organization display name.
func (m *UserManager) UpdateOrganizationName(ctx context.Context, orgName, actor string) (SystemSetupConfig, error) {
	orgName = strings.TrimSpace(orgName)
	if orgName == "" {
		orgName = "Sentinel EDR"
	}
	m.mu.RLock()
	cfg := m.setupCfg
	m.mu.RUnlock()

	cfg.OrganizationName = orgName
	if !cfg.SetupCompleted {
		cfg.SetupCompleted = true
		cfg.SetupCompletedAt = time.Now().UTC().Unix()
		cfg.SetupCompletedBy = actor
	}
	if err := m.persistSetupConfig(ctx, cfg); err != nil {
		return SystemSetupConfig{}, err
	}
	m.mu.Lock()
	m.setupCfg = cfg
	m.mu.Unlock()
	return cfg, nil
}

// IssueToken creates a signed HMAC-SHA256 session token bound to the user's token_version.
func (m *UserManager) IssueToken(u *postgres.UserRecord) (string, time.Time, error) {
	now := time.Now().UTC()
	exp := now.Add(defaultSessionTTL)
	payload := sessionTokenPayload{
		Sub:  u.ID,
		Usr:  u.Username,
		Role: u.Role,
		Ver:  u.TokenVersion,
		Iat:  now.Unix(),
		Exp:  exp.Unix(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", time.Time{}, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	sig := m.signPayload(encoded)
	return encoded + "." + sig, exp, nil
}

func (m *UserManager) signPayload(encoded string) string {
	mac := hmac.New(sha256.New, m.tokenSecret)
	_, _ = mac.Write([]byte(encoded))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// ValidateToken verifies signature, expiry, user existence, enabled flag, and token_version.
func (m *UserManager) ValidateToken(ctx context.Context, token string) (*postgres.UserRecord, error) {
	parts := strings.SplitN(strings.TrimSpace(token), ".", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, ErrInvalidToken
	}
	expectedSig := m.signPayload(parts[0])
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedSig)) != 1 {
		return nil, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var payload sessionTokenPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, ErrInvalidToken
	}
	if payload.Sub == "" || time.Now().UTC().Unix() >= payload.Exp {
		return nil, ErrInvalidToken
	}
	user, found, err := m.getByID(ctx, payload.Sub)
	if err != nil || !found || user == nil {
		return nil, ErrInvalidToken
	}
	if !user.Enabled || user.TokenVersion != payload.Ver {
		return nil, ErrInvalidToken
	}
	return user, nil
}

func (m *UserManager) checkRateLimit(key string) bool {
	m.rlMu.Lock()
	defer m.rlMu.Unlock()
	cutoff := time.Now().Add(-loginRateLimitWindow)
	list := m.attempts[key]
	pruned := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			pruned = append(pruned, ts)
		}
	}
	if len(pruned) == 0 {
		delete(m.attempts, key)
		return true
	}
	m.attempts[key] = pruned
	return len(pruned) < loginRateLimitMax
}

func (m *UserManager) recordFailure(key string) {
	m.rlMu.Lock()
	defer m.rlMu.Unlock()
	m.attempts[key] = append(m.attempts[key], time.Now())
}

func (m *UserManager) clearFailures(key string) {
	m.rlMu.Lock()
	defer m.rlMu.Unlock()
	delete(m.attempts, key)
}

// Authenticate validates username/password with rate limiting and issues a session token.
func (m *UserManager) Authenticate(ctx context.Context, username, password, clientIP string) (*postgres.UserRecord, string, time.Time, error) {
	normUser := strings.ToLower(strings.TrimSpace(username))
	rlKey := clientIP + "|" + normUser
	if !m.checkRateLimit(rlKey) {
		return nil, "", time.Time{}, ErrTooManyAttempts
	}

	user, found, err := m.getByUsername(ctx, normUser)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if !found || user == nil {
		m.recordFailure(rlKey)
		return nil, "", time.Time{}, ErrInvalidCredentials
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) != nil {
		m.recordFailure(rlKey)
		return nil, "", time.Time{}, ErrInvalidCredentials
	}
	if !user.Enabled {
		return nil, "", time.Time{}, ErrUserDisabled
	}

	m.clearFailures(rlKey)
	now := time.Now().UTC()
	user.LastLoginAt = &now
	if m.pg != nil {
		_ = m.pg.UpdateUserLastLogin(ctx, user.ID, now)
	} else {
		m.mu.Lock()
		if existing, ok := m.users[user.ID]; ok {
			existing.LastLoginAt = &now
			_ = m.saveUsersToFileLocked()
		}
		m.mu.Unlock()
	}

	token, exp, err := m.IssueToken(user)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return user, token, exp, nil
}

// Logout revokes the user's active session tokens by bumping token_version.
func (m *UserManager) Logout(ctx context.Context, userID string) error {
	user, found, err := m.getByID(ctx, userID)
	if err != nil || !found {
		return nil
	}
	user.TokenVersion++
	user.UpdatedAt = time.Now().UTC()
	return m.persistUserUpdate(ctx, user)
}

func (m *UserManager) getByID(ctx context.Context, id string) (*postgres.UserRecord, bool, error) {
	if m.pg != nil {
		return m.pg.GetUserByID(ctx, id)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return nil, false, nil
	}
	cp := *u
	return &cp, true, nil
}

func (m *UserManager) getByUsername(ctx context.Context, username string) (*postgres.UserRecord, bool, error) {
	if m.pg != nil {
		return m.pg.GetUserByUsername(ctx, username)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	lower := strings.ToLower(strings.TrimSpace(username))
	for _, u := range m.users {
		if strings.ToLower(u.Username) == lower {
			cp := *u
			return &cp, true, nil
		}
	}
	return nil, false, nil
}

func (m *UserManager) listRecords(ctx context.Context) ([]postgres.UserRecord, error) {
	if m.pg != nil {
		return m.pg.ListUsers(ctx)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]postgres.UserRecord, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].Username < out[j].Username
	})
	return out, nil
}

func (m *UserManager) persistUserUpdate(ctx context.Context, u *postgres.UserRecord) error {
	if m.pg != nil {
		return m.pg.UpdateUser(ctx, *u)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *u
	m.users[u.ID] = &cp
	return m.saveUsersToFileLocked()
}

func countActiveAdmins(users []postgres.UserRecord) int {
	n := 0
	for _, u := range users {
		if u.Role == RoleAdmin && u.Enabled {
			n++
		}
	}
	return n
}

// ListUsers returns all users as JSON-safe public views.
func (m *UserManager) ListUsers(ctx context.Context) ([]UserPublic, error) {
	records, err := m.listRecords(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]UserPublic, len(records))
	for i := range records {
		out[i] = toUserPublic(&records[i])
	}
	return out, nil
}

// CreateUser creates a new user with the requested role.
func (m *UserManager) CreateUser(ctx context.Context, req CreateUserRequest) (UserPublic, error) {
	username, err := normalizeUsername(req.Username)
	if err != nil {
		return UserPublic{}, err
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if !IsValidRole(role) {
		return UserPublic{}, fmt.Errorf("rol inválido %q (use admin, analyst o viewer)", req.Role)
	}
	if err := validatePassword(req.Password); err != nil {
		return UserPublic{}, err
	}
	if _, exists, err := m.getByUsername(ctx, username); err != nil {
		return UserPublic{}, err
	} else if exists {
		return UserPublic{}, ErrUsernameExists
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(strings.TrimSpace(req.Password)), bcrypt.DefaultCost)
	if err != nil {
		return UserPublic{}, fmt.Errorf("hash password: %w", err)
	}
	id, err := generateUserID()
	if err != nil {
		return UserPublic{}, err
	}
	now := time.Now().UTC()
	rec := postgres.UserRecord{
		ID:           id,
		Username:     username,
		DisplayName:  strings.TrimSpace(req.DisplayName),
		Email:        strings.TrimSpace(req.Email),
		Role:         role,
		PasswordHash: string(hash),
		Enabled:      true,
		TokenVersion: 1,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if rec.DisplayName == "" {
		rec.DisplayName = username
	}

	if m.pg != nil {
		if err := m.pg.CreateUser(ctx, rec); err != nil {
			return UserPublic{}, err
		}
	} else {
		m.mu.Lock()
		cp := rec
		m.users[rec.ID] = &cp
		if err := m.saveUsersToFileLocked(); err != nil {
			delete(m.users, rec.ID)
			m.mu.Unlock()
			return UserPublic{}, err
		}
		m.mu.Unlock()
	}
	return toUserPublic(&rec), nil
}

// UpdateUser updates profile, role, or enabled status of a user.
func (m *UserManager) UpdateUser(ctx context.Context, id string, req UpdateUserRequest, actorID string) (UserPublic, error) {
	user, found, err := m.getByID(ctx, id)
	if err != nil {
		return UserPublic{}, err
	}
	if !found || user == nil {
		return UserPublic{}, ErrUserNotFound
	}

	roleChanged := false
	enabledChanged := false

	if req.DisplayName != nil {
		user.DisplayName = strings.TrimSpace(*req.DisplayName)
	}
	if req.Email != nil {
		user.Email = strings.TrimSpace(*req.Email)
	}
	if req.Role != nil {
		newRole := strings.ToLower(strings.TrimSpace(*req.Role))
		if !IsValidRole(newRole) {
			return UserPublic{}, fmt.Errorf("rol inválido %q (use admin, analyst o viewer)", *req.Role)
		}
		if newRole != user.Role {
			roleChanged = true
			user.Role = newRole
		}
	}
	if req.Enabled != nil {
		if !*req.Enabled && actorID != "" && actorID == user.ID {
			return UserPublic{}, ErrCannotModifySelf
		}
		if *req.Enabled != user.Enabled {
			enabledChanged = true
			user.Enabled = *req.Enabled
		}
	}

	if roleChanged || enabledChanged {
		all, err := m.listRecords(ctx)
		if err != nil {
			return UserPublic{}, err
		}
		// Ensure at least one active admin remains.
		remainingAdmins := 0
		for _, item := range all {
			if item.ID == user.ID {
				if user.Role == RoleAdmin && user.Enabled {
					remainingAdmins++
				}
			} else if item.Role == RoleAdmin && item.Enabled {
				remainingAdmins++
			}
		}
		if remainingAdmins == 0 {
			return UserPublic{}, ErrLastAdmin
		}
		user.TokenVersion++
	}

	user.UpdatedAt = time.Now().UTC()
	if err := m.persistUserUpdate(ctx, user); err != nil {
		return UserPublic{}, err
	}
	return toUserPublic(user), nil
}

// ResetUserPassword sets a new password for any user (admin operation) and revokes old tokens.
func (m *UserManager) ResetUserPassword(ctx context.Context, id, newPassword string) error {
	if err := validatePassword(newPassword); err != nil {
		return err
	}
	user, found, err := m.getByID(ctx, id)
	if err != nil {
		return err
	}
	if !found || user == nil {
		return ErrUserNotFound
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(strings.TrimSpace(newPassword)), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	newVer := user.TokenVersion + 1
	if m.pg != nil {
		return m.pg.UpdateUserPassword(ctx, id, string(hash), newVer)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.users[id]; ok {
		existing.PasswordHash = string(hash)
		existing.TokenVersion = newVer
		existing.UpdatedAt = time.Now().UTC()
		return m.saveUsersToFileLocked()
	}
	return ErrUserNotFound
}

// ChangeOwnPassword verifies the current password, updates the hash, bumps token_version,
// and returns a fresh session token so the user stays signed in.
func (m *UserManager) ChangeOwnPassword(ctx context.Context, userID, currentPassword, newPassword string) (*postgres.UserRecord, string, time.Time, error) {
	if err := validatePassword(newPassword); err != nil {
		return nil, "", time.Time{}, err
	}
	user, found, err := m.getByID(ctx, userID)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if !found || user == nil {
		return nil, "", time.Time{}, ErrUserNotFound
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(currentPassword)) != nil {
		return nil, "", time.Time{}, errors.New("la contraseña actual no es correcta")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(strings.TrimSpace(newPassword)), bcrypt.DefaultCost)
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("hash password: %w", err)
	}
	newVer := user.TokenVersion + 1
	user.PasswordHash = string(hash)
	user.TokenVersion = newVer
	user.UpdatedAt = time.Now().UTC()

	if m.pg != nil {
		if err := m.pg.UpdateUserPassword(ctx, userID, string(hash), newVer); err != nil {
			return nil, "", time.Time{}, err
		}
	} else {
		m.mu.Lock()
		if existing, ok := m.users[userID]; ok {
			existing.PasswordHash = string(hash)
			existing.TokenVersion = newVer
			existing.UpdatedAt = user.UpdatedAt
			if err := m.saveUsersToFileLocked(); err != nil {
				m.mu.Unlock()
				return nil, "", time.Time{}, err
			}
		}
		m.mu.Unlock()
	}

	token, exp, err := m.IssueToken(user)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return user, token, exp, nil
}

// DeleteUser removes a user unless it is the caller's own account or the last active admin.
func (m *UserManager) DeleteUser(ctx context.Context, id, actorID string) error {
	if actorID != "" && actorID == id {
		return ErrCannotModifySelf
	}
	user, found, err := m.getByID(ctx, id)
	if err != nil {
		return err
	}
	if !found || user == nil {
		return ErrUserNotFound
	}
	if user.Role == RoleAdmin && user.Enabled {
		all, err := m.listRecords(ctx)
		if err != nil {
			return err
		}
		if countActiveAdmins(all) <= 1 {
			return ErrLastAdmin
		}
	}
	if m.pg != nil {
		return m.pg.DeleteUser(ctx, id)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.users, id)
	return m.saveUsersToFileLocked()
}
