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
	quarantineDir string
	allowlistPath string
	actionsPath   string
	actionsMu     sync.Mutex
	recordsMu     sync.Mutex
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
	entries, _ := rm.LoadAllowlist()

	for _, entry := range entries {
		if entry.Enabled && entry.EntryType == entryType && entry.Value == value {
			return true, &entry
		}
	}
	return false, nil
}

// AddToAllowlist añade un elemento a la lista de permitidos
func (rm *ResponseManager) AddToAllowlist(entry AllowlistEntry) error {
	entries, _ := rm.LoadAllowlist()
	entry.EntryID = fmt.Sprintf("allow_%d", time.Now().UnixNano())
	entry.AddedAt = time.Now()
	entry.Enabled = true
	entries = append(entries, entry)

	return rm.SaveAllowlist(entries)
}

// RemoveFromAllowlist elimina un elemento de la lista de permitidos
func (rm *ResponseManager) RemoveFromAllowlist(entryID string) error {
	entries, _ := rm.LoadAllowlist()
	for i, entry := range entries {
		if entry.EntryID == entryID {
			entries = append(entries[:i], entries[i+1:]...)
			return rm.SaveAllowlist(entries)
		}
	}
	return fmt.Errorf("entry not found")
}

// LoadAllowlist carga la lista de permitidos
func (rm *ResponseManager) LoadAllowlist() ([]AllowlistEntry, error) {
	data, err := os.ReadFile(rm.allowlistPath)
	if err != nil {
		if os.IsNotExist(err) {
			return []AllowlistEntry{}, nil
		}
		return nil, err
	}

	var entries []AllowlistEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// SaveAllowlist guarda la lista de permitidos
func (rm *ResponseManager) SaveAllowlist(entries []AllowlistEntry) error {
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(rm.allowlistPath, data, 0644)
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
	case "kill", "terminate", "suspend", "resume", "quarantine", "block", "isolate":
		return true
	default:
		return false
	}
}

// AgentActionSupported reports whether the agent implements the action type.
func AgentActionSupported(actionType string) bool {
	switch strings.ToLower(strings.TrimSpace(actionType)) {
	case "kill", "terminate", "suspend", "resume", "quarantine", "block", "allow",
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

// GenerateScoreBreakdown genera el desglose del scoring
func GenerateScoreBreakdown(score int32, threatCategory string, indicators []string) []ScoreComponent {
	components := []ScoreComponent{}

	// Componente base por severidad
	base := ScoreComponent{
		Factor: "Base Severity",
		Value:  int(float32(score) * 0.4),
		Weight: 40,
		Reason: fmt.Sprintf("Nivel base basado en categoría: %s", threatCategory),
	}
	components = append(components, base)

	// Componente por indicadores encontrados
	if len(indicators) > 0 {
		indicatorScore := ScoreComponent{
			Factor: "IoC Matches",
			Value:  int(float32(len(indicators)) * 10),
			Weight: 30,
			Reason: fmt.Sprintf("%d indicadores de compromiso encontrados", len(indicators)),
		}
		components = append(components, indicatorScore)
	}

	// Componente por técnicas MITRE ATT&CK
	mitreScore := ScoreComponent{
		Factor: "MITRE ATT&CK Techniques",
		Value:  15,
		Weight: 15,
		Reason: "Técnicas de ataque identificadas",
	}
	components = append(components, mitreScore)

	// Componente contextual
	contextScore := ScoreComponent{
		Factor: "Context Analysis",
		Value:  15,
		Weight: 15,
		Reason: "Análisis contextual del comportamiento",
	}
	components = append(components, contextScore)

	return components
}

func init() {
	log.Println("Response Manager initialized")
}
