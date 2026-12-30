package response

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
)

// ResponseActionType define el tipo de acción de respuesta
type ResponseActionType string

const (
	ActionBlock       ResponseActionType = "block"       // Bloquear proceso
	ActionQuarantine  ResponseActionType = "quarantine"  // Mover a cuarentena
	ActionTerminate   ResponseActionType = "terminate"   // Terminar proceso
	ActionAllow       ResponseActionType = "allow"       // Permitir ( whitelist)
	ActionInvestigate ResponseActionType = "investigate" // Requiere investigación
)

// ThreatSeverity niveles de amenaza
type ThreatSeverity string

const (
	SeverityInfo     ThreatSeverity = "info"
	SeverityLow      ThreatSeverity = "low"
	SeverityMedium   ThreatSeverity = "medium"
	SeverityHigh     ThreatSeverity = "high"
	SeverityCritical ThreatSeverity = "critical"
)

// DetectionMethod método de detección
type DetectionMethod string

const (
	MethodSigmaRule   DetectionMethod = "sigma_rule"   // Regla Sigma
	MethodYARA        DetectionMethod = "yara"         // Firma YARA
	MethodHeuristic   DetectionMethod = "heuristic"    // Análisis heurístico
	MethodThreatIntel DetectionMethod = "threat_intel" // Inteligencia de amenazas
	MethodBehavioral  DetectionMethod = "behavioral"   // Comportamiento anómalo
)

// QuarantineRecord representa un archivo en cuarentena
type QuarantineRecord struct {
	QuarantineID    string    `json:"quarantine_id"`
	OriginalPath    string    `json:"original_path"`
	QuarantinePath  string    `json:"quarantine_path"`
	FileName        string    `json:"file_name"`
	FileHash        string    `json:"file_hash"`
	FileSize        int64     `json:"file_size"`
	ThreatType      string    `json:"threat_type"`
	Severity        string    `json:"severity"`
	DetectionRule   string    `json:"detection_rule"`
	DetectionScore  int32     `json:"detection_score"`
	HostID          string    `json:"host_id"`
	QuarantinedAt   time.Time `json:"quarantined_at"`
	QuarantinedBy   string    `json:"quarantined_by"` // "auto" o usuario
	Reason          string    `json:"reason"`
	OriginalEventID string    `json:"original_event_id"`
}

// AllowlistEntry entrada en la lista de permitidos
type AllowlistEntry struct {
	EntryID     string     `json:"entry_id"`
	EntryType   string     `json:"entry_type"` // "file_hash", "path", "process_name", "domain", "ip"
	Value       string     `json:"value"`
	Description string     `json:"description"`
	AddedBy     string     `json:"added_by"`
	AddedAt     time.Time  `json:"added_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Enabled     bool       `json:"enabled"`
	// Condiciones opcionales de ámbito (falso positivo acotado). Si están
	// vacías no restringen: la entrada coincide por su valor tal cual. Cada
	// condición presente debe cumplirse además de la coincidencia del valor.
	// Ej.: dominio + proceso evita que una tarea legítima (rclone -> S3)
	// abra la puerta a cualquier otro proceso exfiltrando por ese dominio.
	ProcessName   string `json:"process_name,omitempty"`
	ProcessPath   string `json:"process_path,omitempty"`
	ParentName    string `json:"parent_name,omitempty"`
	ParentPath    string `json:"parent_path,omitempty"`
	RemotePort    int    `json:"remote_port,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	URLPrefix     string `json:"url_prefix,omitempty"`     // prefijo de URL (p. ej. bucket S3)
	AccessKey     string `json:"access_key,omitempty"`     // access key ID presente en URL o línea de comandos
	HostID        string `json:"host_id,omitempty"`        // "" = todos los endpoints
	RuleID        string `json:"rule_id,omitempty"`        // "" = todas las reglas aplicables
	CommandPrefix string `json:"command_prefix,omitempty"` // prefijo exacto de línea de comandos
	User          string `json:"user,omitempty"`           // usuario de ejecución esperado
}

// HasScope indica si la entrada lleva alguna condición de ámbito.
func (e AllowlistEntry) HasScope() bool {
	return e.ProcessName != "" || e.ProcessPath != "" || e.ParentName != "" ||
		e.ParentPath != "" || e.RemotePort > 0 || e.SHA256 != "" ||
		e.URLPrefix != "" || e.AccessKey != "" || e.HostID != "" ||
		e.RuleID != "" || e.CommandPrefix != "" || e.User != ""
}

// Expired indica si la entrada tiene un TTL vencido.
func (e AllowlistEntry) Expired(now time.Time) bool {
	return e.ExpiresAt != nil && now.After(*e.ExpiresAt)
}

// AllowContext contexto del evento observado que se contrasta con las
// condiciones de ámbito de una entrada. Un contexto vacío solo puede
// satisfacer entradas sin condiciones.
type AllowContext struct {
	ProcessName string
	ProcessPath string
	ParentName  string
	ParentPath  string
	SHA256      string
	HostID      string
	RawURL      string // URL completa observada (para URLPrefix y AccessKey)
	CommandLine string // línea de comandos del proceso (para AccessKey y CommandPrefix)
	RuleID      string // regla que generó la alerta
	User        string // usuario del proceso
	FilePath    string // ruta de fichero afectado
	RemoteIP    string // dirección IP remota
	RemotePort  int    // puerto remoto observado
}

// matchesScope informa si las condiciones de la entrada se cumplen en el
// contexto dado. El valor principal se valida aparte en IsAllowedCtx o ShouldSuppressAlert.
func (e AllowlistEntry) matchesScope(ctx AllowContext, now time.Time) bool {
	if e.Expired(now) {
		return false
	}
	if e.ProcessName != "" && !processNameMatches(ctx.ProcessName, e.ProcessName) {
		return false
	}
	if e.ProcessPath != "" && !strings.EqualFold(strings.TrimSpace(ctx.ProcessPath), e.ProcessPath) &&
		!strings.HasSuffix(strings.ToLower(strings.TrimSpace(ctx.ProcessPath)), strings.ToLower(e.ProcessPath)) {
		return false
	}
	if e.ParentName != "" &&
		!(ctx.ParentName != "" && processNameMatches(ctx.ParentName, e.ParentName)) &&
		!(ctx.ParentPath != "" && processNameMatches(ctx.ParentPath, e.ParentName)) {
		return false
	}
	if e.ParentPath != "" && (ctx.ParentPath == "" ||
		(!strings.EqualFold(strings.TrimSpace(ctx.ParentPath), e.ParentPath) &&
			!strings.HasSuffix(strings.ToLower(strings.TrimSpace(ctx.ParentPath)), strings.ToLower(e.ParentPath)))) {
		return false
	}
	if e.RemotePort > 0 && ctx.RemotePort != e.RemotePort {
		return false
	}
	if e.SHA256 != "" && !strings.EqualFold(strings.TrimSpace(ctx.SHA256), e.SHA256) {
		return false
	}
	if e.URLPrefix != "" && !strings.HasPrefix(ctx.RawURL, e.URLPrefix) {
		return false
	}
	if e.AccessKey != "" && !strings.Contains(ctx.RawURL, e.AccessKey) && !strings.Contains(ctx.CommandLine, e.AccessKey) {
		return false
	}
	if e.HostID != "" && !strings.EqualFold(strings.TrimSpace(ctx.HostID), e.HostID) {
		return false
	}
	if e.RuleID != "" && !strings.EqualFold(strings.TrimSpace(ctx.RuleID), e.RuleID) {
		return false
	}
	if e.CommandPrefix != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ctx.CommandLine)), strings.ToLower(strings.TrimSpace(e.CommandPrefix))) {
		return false
	}
	if e.User != "" && !strings.EqualFold(strings.TrimSpace(ctx.User), strings.TrimSpace(e.User)) {
		return false
	}
	return true
}

func sameAllowlistScope(a, b AllowlistEntry) bool {
	return strings.EqualFold(a.ProcessName, b.ProcessName) &&
		strings.EqualFold(a.ProcessPath, b.ProcessPath) &&
		strings.EqualFold(a.ParentName, b.ParentName) &&
		strings.EqualFold(a.ParentPath, b.ParentPath) &&
		a.RemotePort == b.RemotePort &&
		strings.EqualFold(a.SHA256, b.SHA256) &&
		a.URLPrefix == b.URLPrefix &&
		a.AccessKey == b.AccessKey &&
		strings.EqualFold(a.HostID, b.HostID) &&
		strings.EqualFold(a.RuleID, b.RuleID) &&
		strings.EqualFold(a.CommandPrefix, b.CommandPrefix) &&
		strings.EqualFold(a.User, b.User)
}

func crossPlatformBase(p string) string {
	if idx := strings.LastIndexAny(p, `/\`); idx >= 0 {
		return p[idx+1:]
	}
	return p
}

// processNameMatches compara nombres de proceso permitiendo coincidencia por
// nombre base en rutas Linux y Windows indistintamente: la entrada "rclone"
// casa con "/usr/bin/rclone" y "meshagent" con "/opt/mesh/meshagent".
func processNameMatches(ctxName, entryName string) bool {
	ctxName = strings.TrimSpace(ctxName)
	entryName = strings.TrimSpace(entryName)
	if strings.EqualFold(ctxName, entryName) {
		return true
	}
	return strings.EqualFold(crossPlatformBase(ctxName), entryName)
}

// ResponseAction acción de respuesta para una amenaza
type ResponseAction struct {
	ActionID     string             `json:"action_id"`
	AlertID      string             `json:"alert_id"`
	HostID       string             `json:"host_id,omitempty"`
	ActionType   ResponseActionType `json:"action_type"`
	TargetID     string             `json:"target_id"`   // PID, hash, path
	TargetType   string             `json:"target_type"` // "process", "file", "network", "host"
	Status       string             `json:"status"`      // "pending", "executed", "failed"
	ExecutedAt   *time.Time         `json:"executed_at,omitempty"`
	ExecutedBy   string             `json:"executed_by"` // "auto", "user"
	Result       string             `json:"result"`      // "success", "error"
	ErrorMessage string             `json:"error_message,omitempty"`
}

// AlertDetails detalles extendidos de una alerta
type AlertDetails struct {
	AlertID            string           `json:"alert_id"`
	HostID             string           `json:"host_id"`
	Severity           string           `json:"severity"`
	Title              string           `json:"title"`
	Description        string           `json:"description"`
	DetectionType      string           `json:"detection_type"`
	DetectionRule      string           `json:"detection_rule"`
	DetectionMethod    DetectionMethod  `json:"detection_method"`
	DetectionScore     int32            `json:"detection_score"`
	ScoreBreakdown     []ScoreComponent `json:"score_breakdown"` // Desglose del scoring
	ThreatCategory     string           `json:"threat_category"`
	MITREAttack        []string         `json:"mitre_attack"` // Técnicas MITRE ATT&CK
	Indicators         []string         `json:"indicators"`   // IoCs asociados
	AffectedProcess    ProcessInfo      `json:"affected_process,omitempty"`
	AffectedFile       FileInfo         `json:"affected_file,omitempty"`
	AffectedNetwork    NetworkInfo      `json:"affected_network,omitempty"`
	RecommendedActions []string         `json:"recommended_actions"`
	Timestamp          time.Time        `json:"timestamp"`
	Status             string           `json:"status"`
	ResponseActions    []ResponseAction `json:"response_actions,omitempty"`
}

// ScoreComponent componente individual del scoring
type ScoreComponent struct {
	Factor string `json:"factor"`
	Value  int    `json:"value"`
	Weight int    `json:"weight"`
	Reason string `json:"reason"`
}

// ProcessInfo información del proceso afectado
type ProcessInfo struct {
	PID         int    `json:"pid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	CommandLine string `json:"command_line"`
	User        string `json:"user"`
	ParentPID   int    `json:"parent_pid"`
	ParentName  string `json:"parent_name"`
	Hash        string `json:"hash"`
	Signed      bool   `json:"signed"`
	Signer      string `json:"signer,omitempty"`
}

// FileInfo información del archivo afectado
type FileInfo struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	Hash   string `json:"hash"`
	Size   int64  `json:"size"`
	Signed bool   `json:"signed"`
	Signer string `json:"signer,omitempty"`
}

// NetworkInfo información de red afectada
type NetworkInfo struct {
	Protocol      string `json:"protocol"`
	LocalAddress  string `json:"local_address"`
	LocalPort     int    `json:"local_port"`
	RemoteAddress string `json:"remote_address"`
	RemotePort    int    `json:"remote_port"`
	Domain        string `json:"domain,omitempty"`
}

// ResponseManager maneja las acciones de respuesta
type ResponseManager struct {
	quarantineDir   string
	allowlistPath   string
	actionsPath     string
	actionsMu       sync.Mutex
	recordsMu       sync.Mutex
	allowlistMu     sync.RWMutex
	allowlistCache  []AllowlistEntry
	allowlistLoaded bool
}

// NewResponseManager crea un nuevo manager de respuesta
func NewResponseManager(basePath string) *ResponseManager {
	quarantineDir := filepath.Join(basePath, "quarantine")
	allowlistPath := filepath.Join(basePath, "allowlist.json")
	actionsPath := filepath.Join(basePath, "response_actions.json")

	// Crear directorio de cuarentena si no existe
	os.MkdirAll(quarantineDir, 0755)
	os.MkdirAll(basePath, 0755)

	return &ResponseManager{
		quarantineDir: quarantineDir,
		allowlistPath: allowlistPath,
		actionsPath:   actionsPath,
	}
}

// IsAllowed verifica si un elemento está en la lista de permitidos
func (rm *ResponseManager) IsAllowed(entryType, value string) (bool, *AllowlistEntry) {
	return rm.IsAllowedCtx(entryType, value, AllowContext{})
}

// IsAllowedCtx verifica si un elemento está permitido contrastando además las
// condiciones de ámbito de cada entrada con el contexto del evento. Con un
// contexto vacío solo casan entradas sin condiciones: las acotadas nunca se
// degradan a coincidencia amplia.
func (rm *ResponseManager) IsAllowedCtx(entryType, value string, ctx AllowContext) (bool, *AllowlistEntry) {
	entries := rm.allowlistSnapshot()
	now := time.Now()

	switch entryType {
	case "domain":
		d := common.NormalizeDomain(value)
		if d == "" {
			return false, nil
		}
		for i := range entries {
			entry := entries[i]
			if !entry.Enabled || entry.EntryType != "domain" || entry.Expired(now) {
				continue
			}
			ed := common.NormalizeDomain(entry.Value)
			if ed == "" || (d != ed && !strings.HasSuffix(d, "."+ed)) {
				continue
			}
			if !entry.matchesScope(ctx, now) {
				continue
			}
			matched := entry
			return true, &matched
		}
		return false, nil
	case "url":
		normURL, host, ok := common.NormalizeURL(value)
		if ctx.RawURL == "" {
			// El valor consultado es la URL observada: úsala para las
			// condiciones de prefijo y access key si el llamador no aportó
			// una URL más completa.
			ctx.RawURL = value
		}
		for i := range entries {
			entry := entries[i]
			if !entry.Enabled || entry.Expired(now) {
				continue
			}
			if entry.EntryType == "url" {
				if eNorm, _, eOk := common.NormalizeURL(entry.Value); (ok && eOk && normURL == eNorm) || entry.Value == value {
					if entry.matchesScope(ctx, now) {
						matched := entry
						return true, &matched
					}
				}
			}
			if entry.EntryType == "domain" && host != "" {
				ed := common.NormalizeDomain(entry.Value)
				if ed != "" && (host == ed || strings.HasSuffix(host, "."+ed)) && entry.matchesScope(ctx, now) {
					matched := entry
					return true, &matched
				}
			}
		}
		return false, nil
	default:
		for i := range entries {
			entry := entries[i]
			if entry.Enabled && entry.EntryType == entryType && strings.EqualFold(entry.Value, value) && entry.matchesScope(ctx, now) {
				matched := entry
				return true, &matched
			}
		}
		return false, nil
	}
}

// ShouldSuppressAlert evalúa en memoria si una alerta debe suprimirse mediante
// una exclusión controlada, vigente y con ámbito verificado. Nunca permite que
// una exclusión por nombre de proceso sin condiciones de ámbito desactive
// alertas críticas.
func (rm *ResponseManager) ShouldSuppressAlert(ruleID, severity string, ctx AllowContext) (bool, *AllowlistEntry) {
	entries := rm.allowlistSnapshot()
	if len(entries) == 0 {
		return false, nil
	}
	ctx.RuleID = ruleID
	now := time.Now()
	isCritical := strings.EqualFold(severity, "critical")

	for i := range entries {
		entry := entries[i]
		if !entry.Enabled || entry.Expired(now) {
			continue
		}
		if !entry.matchesScope(ctx, now) {
			continue
		}
		var primaryMatch bool
		switch strings.ToLower(strings.TrimSpace(entry.EntryType)) {
		case "file_hash":
			primaryMatch = ctx.SHA256 != "" && strings.EqualFold(strings.TrimSpace(entry.Value), strings.TrimSpace(ctx.SHA256))
		case "path":
			val := strings.TrimSpace(entry.Value)
			primaryMatch = (ctx.ProcessPath != "" && strings.EqualFold(val, strings.TrimSpace(ctx.ProcessPath))) ||
				(ctx.FilePath != "" && strings.EqualFold(val, strings.TrimSpace(ctx.FilePath)))
		case "process_name", "process":
			// Una exclusión por mero nombre de proceso exige al menos una condición
			// adicional de ámbito para no abrir un punto ciego global, y jamás
			// suprime alertas críticas sin hash SHA-256 verificado.
			if !entry.HasScope() || (isCritical && entry.SHA256 == "") {
				continue
			}
			primaryMatch = ctx.ProcessName != "" && processNameMatches(ctx.ProcessName, entry.Value)
		case "ip":
			primaryMatch = ctx.RemoteIP != "" && strings.EqualFold(strings.TrimSpace(entry.Value), strings.TrimSpace(ctx.RemoteIP))
		case "rule":
			if !entry.HasScope() {
				continue
			}
			primaryMatch = ruleID != "" && strings.EqualFold(strings.TrimSpace(entry.Value), strings.TrimSpace(ruleID))
		case "domain":
			if ctx.RawURL != "" {
				ok, m := rm.IsAllowedCtx("url", ctx.RawURL, ctx)
				if ok && m != nil && m.EntryID == entry.EntryID {
					primaryMatch = true
				} else if nd := common.NormalizeDomain(ctx.RawURL); nd != "" {
					ok2, m2 := rm.IsAllowedCtx("domain", nd, ctx)
					if ok2 && m2 != nil && m2.EntryID == entry.EntryID {
						primaryMatch = true
					}
				}
			}
		case "url":
			if ctx.RawURL != "" {
				ok, m := rm.IsAllowedCtx("url", ctx.RawURL, ctx)
				if ok && m != nil && m.EntryID == entry.EntryID {
					primaryMatch = true
				}
			}
		}
		if primaryMatch {
			matched := entry
			return true, &matched
		}
	}
	return false, nil
}

// AddToAllowlist añade un elemento a la lista de permitidos
func (rm *ResponseManager) AddToAllowlist(entry AllowlistEntry) error {
	rm.allowlistMu.Lock()
	defer rm.allowlistMu.Unlock()

	entries, err := rm.loadAllowlistUnlocked()
	if err != nil {
		return err
	}
	entry.EntryType = strings.ToLower(strings.TrimSpace(entry.EntryType))
	if entry.EntryType == "process" {
		entry.EntryType = "process_name"
	}
	entry.Value = strings.TrimSpace(entry.Value)
	entry.ProcessName = strings.TrimSpace(entry.ProcessName)
	entry.ProcessPath = strings.TrimSpace(entry.ProcessPath)
	entry.ParentName = strings.TrimSpace(entry.ParentName)
	entry.ParentPath = strings.TrimSpace(entry.ParentPath)
	entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
	entry.URLPrefix = strings.TrimSpace(entry.URLPrefix)
	entry.AccessKey = strings.TrimSpace(entry.AccessKey)
	entry.HostID = strings.TrimSpace(entry.HostID)
	entry.RuleID = strings.TrimSpace(entry.RuleID)
	entry.CommandPrefix = strings.TrimSpace(entry.CommandPrefix)
	entry.User = strings.TrimSpace(entry.User)

	switch entry.EntryType {
	case "domain":
		if nd := common.NormalizeDomain(entry.Value); nd != "" {
			entry.Value = nd
		}
	case "url":
		if nu, _, ok := common.NormalizeURL(entry.Value); ok {
			entry.Value = nu
		}
	}
	for _, existing := range entries {
		if existing.Enabled && existing.EntryType == entry.EntryType &&
			strings.EqualFold(existing.Value, entry.Value) &&
			sameAllowlistScope(existing, entry) {
			return nil
		}
	}
	if entry.EntryID == "" {
		entry.EntryID = fmt.Sprintf("allow_%d", time.Now().UnixNano())
	}
	if entry.AddedAt.IsZero() {
		entry.AddedAt = time.Now()
	}
	entry.Enabled = true
	entries = append(entries, entry)

	return rm.saveAllowlistUnlocked(entries)
}

// RemoveFromAllowlist elimina un elemento de la lista de permitidos
func (rm *ResponseManager) RemoveFromAllowlist(entryID string) error {
	rm.allowlistMu.Lock()
	defer rm.allowlistMu.Unlock()

	entries, err := rm.loadAllowlistUnlocked()
	if err != nil {
		return err
	}
	for i, entry := range entries {
		if entry.EntryID == entryID {
			entries = append(entries[:i], entries[i+1:]...)
			return rm.saveAllowlistUnlocked(entries)
		}
	}
	return fmt.Errorf("entry not found")
}

func (rm *ResponseManager) allowlistSnapshot() []AllowlistEntry {
	rm.allowlistMu.RLock()
	if rm.allowlistLoaded {
		cp := make([]AllowlistEntry, len(rm.allowlistCache))
		copy(cp, rm.allowlistCache)
		rm.allowlistMu.RUnlock()
		return cp
	}
	rm.allowlistMu.RUnlock()

	entries, _ := rm.LoadAllowlist()
	return entries
}

// LoadAllowlist carga la lista de permitidos (con caché en memoria sincronizada).
func (rm *ResponseManager) LoadAllowlist() ([]AllowlistEntry, error) {
	rm.allowlistMu.RLock()
	if rm.allowlistLoaded {
		cp := make([]AllowlistEntry, len(rm.allowlistCache))
		copy(cp, rm.allowlistCache)
		rm.allowlistMu.RUnlock()
		return cp, nil
	}
	rm.allowlistMu.RUnlock()

	rm.allowlistMu.Lock()
	defer rm.allowlistMu.Unlock()
	if rm.allowlistLoaded {
		cp := make([]AllowlistEntry, len(rm.allowlistCache))
		copy(cp, rm.allowlistCache)
		return cp, nil
	}
	entries, err := rm.loadAllowlistUnlocked()
	if err != nil {
		return nil, err
	}
	cp := make([]AllowlistEntry, len(entries))
	copy(cp, entries)
	return cp, nil
}

func (rm *ResponseManager) loadAllowlistUnlocked() ([]AllowlistEntry, error) {
	if rm.allowlistLoaded {
		cp := make([]AllowlistEntry, len(rm.allowlistCache))
		copy(cp, rm.allowlistCache)
		return cp, nil
	}
	data, err := os.ReadFile(rm.allowlistPath)
	if err != nil {
		if os.IsNotExist(err) {
			rm.allowlistCache = []AllowlistEntry{}
			rm.allowlistLoaded = true
			return []AllowlistEntry{}, nil
		}
		return nil, err
	}

	var entries []AllowlistEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	rm.allowlistCache = make([]AllowlistEntry, len(entries))
	copy(rm.allowlistCache, entries)
	rm.allowlistLoaded = true
	return entries, nil
}

// SaveAllowlist guarda la lista de permitidos y actualiza la caché en memoria.
func (rm *ResponseManager) SaveAllowlist(entries []AllowlistEntry) error {
	rm.allowlistMu.Lock()
	defer rm.allowlistMu.Unlock()
	return rm.saveAllowlistUnlocked(entries)
}

func (rm *ResponseManager) saveAllowlistUnlocked(entries []AllowlistEntry) error {
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(rm.allowlistPath, data, 0644); err != nil {
		return err
	}
	rm.allowlistCache = make([]AllowlistEntry, len(entries))
	copy(rm.allowlistCache, entries)
	rm.allowlistLoaded = true
	return nil
}

// SaveResponseAction guarda un registro de acción de respuesta.
func (rm *ResponseManager) SaveResponseAction(action ResponseAction) error {
	rm.actionsMu.Lock()
	defer rm.actionsMu.Unlock()
	actions, err := rm.loadResponseActionsUnlocked()
	if err != nil {
		return err
	}
	actions = append(actions, action)
	return rm.saveResponseActionsUnlocked(actions)
}

// UpdateResponseAction actualiza el estado y resultado de una acción existente.
func (rm *ResponseManager) UpdateResponseAction(actionID, status, result, errorMessage string) error {
	rm.actionsMu.Lock()
	defer rm.actionsMu.Unlock()
	actions, err := rm.loadResponseActionsUnlocked()
	if err != nil {
		return err
	}
	for i := range actions {
		if actions[i].ActionID == actionID {
			actions[i].Status = status
			actions[i].Result = result
			actions[i].ErrorMessage = errorMessage
			now := time.Now()
			actions[i].ExecutedAt = &now
			return rm.saveResponseActionsUnlocked(actions)
		}
	}
	return fmt.Errorf("response action %s not found", actionID)
}

// LoadResponseActions carga todos los registros de acciones de respuesta.
func (rm *ResponseManager) LoadResponseActions() ([]ResponseAction, error) {
	rm.actionsMu.Lock()
	defer rm.actionsMu.Unlock()
	return rm.loadResponseActionsUnlocked()
}

func (rm *ResponseManager) loadResponseActionsUnlocked() ([]ResponseAction, error) {
	data, err := os.ReadFile(rm.actionsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return []ResponseAction{}, nil
		}
		return nil, err
	}

	var actions []ResponseAction
	if err := json.Unmarshal(data, &actions); err != nil {
		return nil, err
	}
	return actions, nil
}

// SaveResponseActions persiste la lista completa de acciones de respuesta.
func (rm *ResponseManager) SaveResponseActions(actions []ResponseAction) error {
	rm.actionsMu.Lock()
	defer rm.actionsMu.Unlock()
	return rm.saveResponseActionsUnlocked(actions)
}

func (rm *ResponseManager) saveResponseActionsUnlocked(actions []ResponseAction) error {
	data, err := json.MarshalIndent(actions, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(rm.actionsPath, data, 0644)
}

// GetResponseAction devuelve un registro de acción por su ID.
func (rm *ResponseManager) GetResponseAction(actionID string) (*ResponseAction, error) {
	actions, err := rm.LoadResponseActions()
	if err != nil {
		return nil, err
	}
	for i := range actions {
		if actions[i].ActionID == actionID {
			return &actions[i], nil
		}
	}
	return nil, fmt.Errorf("response action not found")
}

// QuarantineFile mueve un archivo a cuarentena
func (rm *ResponseManager) QuarantineFile(ctx context.Context, record QuarantineRecord) error {
	// Generar ID de cuarentena
	record.QuarantineID = fmt.Sprintf("quar_%d", time.Now().UnixNano())
	record.QuarantinedAt = time.Now()
	record.QuarantinePath = filepath.Join(rm.quarantineDir, record.QuarantineID+"_"+record.FileName)

	// Si el archivo original existe, moverlo
	if _, err := os.Stat(record.OriginalPath); err == nil {
		if err := os.Rename(record.OriginalPath, record.QuarantinePath); err != nil {
			// Si falla el rename, intentar copiar y borrar
			data, readErr := os.ReadFile(record.OriginalPath)
			if readErr == nil {
				os.WriteFile(record.QuarantinePath, data, 0644)
				os.Remove(record.OriginalPath)
			} else {
				return fmt.Errorf("failed to quarantine file: %v", err)
			}
		}
	}

	// Guardar registro
	return rm.SaveQuarantineRecord(record)
}

// RestoreFile restaura un archivo de cuarentena
func (rm *ResponseManager) RestoreFile(quarantineID, targetPath string) error {
	record, err := rm.GetQuarantineRecord(quarantineID)
	if err != nil {
		return err
	}

	// Verificar que el archivo existe en cuarentena
	if _, err := os.Stat(record.QuarantinePath); err != nil {
		return fmt.Errorf("file not found in quarantine")
	}

	// Mover de vuelta
	if err := os.Rename(record.QuarantinePath, targetPath); err != nil {
		// Copiar si el rename falla
		data, _ := os.ReadFile(record.QuarantinePath)
		os.WriteFile(targetPath, data, 0644)
		os.Remove(record.QuarantinePath)
	}

	// Marcar como eliminado
	rm.DeleteQuarantineRecord(quarantineID)

	return nil
}

// GetQuarantineRecord obtiene un registro de cuarentena
func (rm *ResponseManager) GetQuarantineRecord(quarantineID string) (*QuarantineRecord, error) {
	records, _ := rm.LoadQuarantineRecords()
	for _, record := range records {
		if record.QuarantineID == quarantineID {
			return &record, nil
		}
	}
	return nil, fmt.Errorf("quarantine record not found")
}

// LoadQuarantineRecords carga todos los registros de cuarentena
func (rm *ResponseManager) LoadQuarantineRecords() ([]QuarantineRecord, error) {
	rm.recordsMu.Lock()
	defer rm.recordsMu.Unlock()
	return rm.loadQuarantineRecordsUnlocked()
}

func (rm *ResponseManager) loadQuarantineRecordsUnlocked() ([]QuarantineRecord, error) {
	recordPath := filepath.Join(rm.quarantineDir, "records.json")
	data, err := os.ReadFile(recordPath)
	if err != nil {
		if os.IsNotExist(err) {
			return []QuarantineRecord{}, nil
		}
		return nil, err
	}

	var records []QuarantineRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, err
	}
	return records, nil
}

// SaveQuarantineRecord guarda un registro de cuarentena
func (rm *ResponseManager) SaveQuarantineRecord(record QuarantineRecord) error {
	rm.recordsMu.Lock()
	defer rm.recordsMu.Unlock()
	records, _ := rm.loadQuarantineRecordsUnlocked()
	for _, existing := range records {
		if existing.QuarantineID == record.QuarantineID {
			return nil
		}
	}
	records = append(records, record)

	recordPath := filepath.Join(rm.quarantineDir, "records.json")
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(recordPath, data, 0644)
}

// DeleteQuarantineRecord elimina un registro de cuarentena
func (rm *ResponseManager) DeleteQuarantineRecord(quarantineID string) error {
	rm.recordsMu.Lock()
	defer rm.recordsMu.Unlock()
	records, _ := rm.loadQuarantineRecordsUnlocked()
	for i, record := range records {
		if record.QuarantineID == quarantineID {
			records = append(records[:i], records[i+1:]...)
			recordPath := filepath.Join(rm.quarantineDir, "records.json")
			data, _ := json.MarshalIndent(records, "", "  ")
			if err := os.WriteFile(recordPath, data, 0644); err != nil {
				return err
			}
			// Only remove local server file when the record is not endpoint-hosted.
			if record.HostID == "" && record.QuarantinePath != "" {
				os.Remove(record.QuarantinePath)
			}
			return nil
		}
	}
	return fmt.Errorf("record not found")
}

// ActionRequiresApproval reports whether an operator approval is required
// before the action is executed on the endpoint. Destructive actions
// (terminate/kill, quarantine, block, isolate) require approval; advisory ones
// (allow, investigate) do not.
func ActionRequiresApproval(actionType string) bool {
	switch strings.ToLower(strings.TrimSpace(actionType)) {
	case "kill", "terminate", "suspend", "resume", "quarantine", "block", "unblock", "block_domain", "block_url", "isolate":
		return true
	default:
		return false
	}
}

// AgentActionSupported reports whether the agent implements the action type.
func AgentActionSupported(actionType string) bool {
	switch strings.ToLower(strings.TrimSpace(actionType)) {
	case "kill", "terminate", "suspend", "resume", "quarantine", "block", "unblock", "allow",
		"block_domain", "unblock_domain", "block_url", "unblock_url", "sync_url_blocklist",
		"isolate", "unisolate", "update", "update_rules",
		"restore_quarantine", "delete_quarantine", "set_policy", "sync_maintenance_windows":
		return true
	default:
		return false
	}
}

// CalculateRecommendedAction determina la acción recomendada basada en el score
func CalculateRecommendedAction(score int32) ResponseActionType {
	if score >= 90 {
		return ActionQuarantine // Amenaza crítica - cuarentena inmediata
	} else if score >= 75 {
		return ActionBlock // Alta - bloquear
	} else if score >= 50 {
		return ActionInvestigate // Media - investigar
	}
	return ActionAllow // Baja - permitir pero monitorear
}

// GetRecommendedActions devuelve acciones recomendadas basadas en la alerta
func GetRecommendedActions(details AlertDetails) []string {
	actions := []string{}

	switch details.Severity {
	case "critical":
		actions = append(actions,
			"Aislar el endpoint de la red inmediatamente",
			"Ejecutar escaneo completo con antivirus",
			"Revisar procesos relacionados",
			"Cambiar credenciales comprometidas",
		)
	case "high":
		actions = append(actions,
			"Bloquear proceso malicioso",
			"Analizar archivo en sandbox",
			"Verificar propagación a otros sistemas",
			"Revisar logs de actividad",
		)
	case "medium":
		actions = append(actions,
			"Monitorear actividad del proceso",
			"Investigar origen del archivo",
			"Verificar si es un falso positivo",
		)
	case "low":
		actions = append(actions,
			"Registrar para monitoreo",
			"Revisar en próximas horas",
		)
	}

	// Acciones específicas por tipo de amenaza
	if details.ThreatCategory == "ransomware" {
		actions = append(actions,
			"NO pagar rescate bajo ninguna circunstancia",
			"Verificar backups disponibles",
			"Aislar sistemas afectados",
		)
	}

	if details.ThreatCategory == "credential_theft" {
		actions = append(actions,
			"Forzar cambio de contraseñas",
			"Revisar accesos no autorizados",
			"Habilitar MFA si no está activo",
		)
	}

	return actions
}

// GenerateScoreBreakdown genera el desglose determinista del scoring de modo
// que la suma de valores coincide exactamente con el score reportado, sin
// fabricar porcentajes incoherentes.
func GenerateScoreBreakdown(score int32, threatCategory string, indicators []string) []ScoreComponent {
	total := int(score)
	if total <= 0 {
		return nil
	}
	if len(indicators) == 0 {
		return []ScoreComponent{
			{
				Factor: "Rule / Behavioral Base",
				Value:  total,
				Weight: 100,
				Reason: fmt.Sprintf("Puntuación derivada de la evidencia observada en categoría %s", threatCategory),
			},
		}
	}
	iocShare := len(indicators) * 10
	if iocShare > total/2 {
		iocShare = total / 2
	}
	baseShare := total - iocShare
	return []ScoreComponent{
		{
			Factor: "Rule / Behavioral Base",
			Value:  baseShare,
			Weight: (baseShare * 100) / total,
			Reason: fmt.Sprintf("Evidencia principal observada en categoría %s", threatCategory),
		},
		{
			Factor: "Corroborated Indicators",
			Value:  iocShare,
			Weight: 100 - ((baseShare * 100) / total),
			Reason: fmt.Sprintf("%d indicadores verificados en la telemetría del evento", len(indicators)),
		},
	}
}

func init() {
	log.Println("Response Manager initialized")
}
