package detection

import (
	"fmt"
	"sort"
	"strings"
)

// DecisionJEV implements the deterministic JEV (Justificación, Evidencia y Veredicto)
// explainability model. It never invents telemetry: ObservedEvidence contains
// exclusively facts present in the event, separated from analytical Inferences
// and operator RecommendedActions.
type DecisionJEV struct {
	Classification        string             `json:"classification"`                   // "legitimate", "anomalous", "suspicious", "malicious"
	Confidence            string             `json:"confidence"`                       // "low", "medium", "high", "very_high"
	ConfidenceBasis       string             `json:"confidence_basis"`                 // deterministic calibration rationale
	Summary               string             `json:"summary"`                          // concise statement of observed event
	Justification         string             `json:"justification"`                    // why the event is risky
	ObservedEvidence      []string           `json:"observed_evidence"`                // verifiable telemetry facts only
	Inferences            []string           `json:"inferences,omitempty"`             // analytical deductions (MITRE, correlation)
	PotentialImpact       string             `json:"potential_impact"`                 // operational risk if unmitigated
	RecommendedActions    []string           `json:"recommended_actions"`              // actionable containment & triage steps
	D3FENDCountermeasures []string           `json:"d3fend_countermeasures,omitempty"` // MITRE D3FEND countermeasures
	PredictiveContext     *PredictiveContext `json:"predictive_context,omitempty"`     // optional predictive layer strictly separated from observed facts
}

// PredictiveContext extends JEV without mixing predictions with observed events.
type PredictiveContext struct {
	ConfirmedFacts       []string `json:"confirmed_facts,omitempty"`
	SuspiciousIndicators []string `json:"suspicious_indicators,omitempty"`
	Inferences           []string `json:"inferences,omitempty"`
	Hypotheses           []string `json:"hypotheses,omitempty"`
	Predictions          []string `json:"predictions,omitempty"`
	AssetExposure        string   `json:"asset_exposure,omitempty"`
	VulnerabilityContext string   `json:"vulnerability_context,omitempty"`
	AttackPathRef        string   `json:"attack_path_ref,omitempty"`
	CampaignContext      string   `json:"campaign_context,omitempty"`
	EvidenceRefs         []string `json:"evidence_refs,omitempty"`
	Confidence           string   `json:"confidence,omitempty"`
}

// EnsureAlertJEV populates ScoreBreakdown and JEV on an alert prior to persistence
// and broadcast if they were not already provided by the originating engine.
func EnsureAlertJEV(a *Alert) {
	if a == nil {
		return
	}
	ensureScoreBreakdown(a)
	if a.JEV != nil {
		return
	}

	evidence := collectObservedEvidence(a)
	classification := classifyAlertActivity(a)
	confidence, confBasis := calibrateConfidence(a, len(evidence))

	var inferences []string
	if len(a.MitreTechniques) > 0 {
		inferences = append(inferences, fmt.Sprintf("Técnicas MITRE ATT&CK asociadas: %s", strings.Join(a.MitreTechniques, ", ")))
	}
	if corrID := stringField(a.EventData, "correlation_id"); corrID != "" {
		inferences = append(inferences, fmt.Sprintf("Evento agrupado bajo cadena de correlación %s", corrID))
	}
	if chain := stringField(a.EventData, "lineage_chain"); chain != "" {
		inferences = append(inferences, fmt.Sprintf("Árbol de ejecución observado: %s", chain))
	}

	summary := strings.TrimSpace(a.RuleTitle)
	if summary == "" {
		summary = "Actividad detectada en endpoint"
	}
	if a.HostID != "" {
		summary = fmt.Sprintf("%s en host %s", summary, a.HostID)
	}

	justification := strings.TrimSpace(a.Description)
	if justification == "" {
		justification = fmt.Sprintf("Detección generada por motor %s (regla %s, severidad %s).", a.Engine, a.RuleID, a.Severity)
	}

	a.JEV = &DecisionJEV{
		Classification:        classification,
		Confidence:            confidence,
		ConfidenceBasis:       confBasis,
		Summary:               summary,
		Justification:         justification,
		ObservedEvidence:      evidence,
		Inferences:            inferences,
		PotentialImpact:       derivePotentialImpact(a),
		RecommendedActions:    deriveRecommendedActions(a),
		D3FENDCountermeasures: D3FENDCountermeasuresForTags(a.Tags),
	}
}

func ensureScoreBreakdown(a *Alert) {
	if a.ScoreBreakdown != nil {
		return
	}
	finalScore := a.Score
	if finalScore <= 0 {
		finalScore = severityScore(a.Severity)
		a.Score = finalScore
	}

	var factors []ScoreFactor
	if rawFactors, ok := a.EventData["factors"].(map[string]interface{}); ok && len(rawFactors) > 0 {
		keys := make([]string, 0, len(rawFactors))
		for k := range rawFactors {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		perWeight := finalScore / float64(len(keys))
		for _, k := range keys {
			factors = append(factors, ScoreFactor{
				Name:        k,
				Weight:      perWeight,
				Description: fmt.Sprintf("%v", rawFactors[k]),
			})
		}
	} else {
		method := a.DetectionMethod
		if method == "" {
			method = "rule"
		}
		factors = []ScoreFactor{
			{
				Name:        fmt.Sprintf("%s:%s", method, a.RuleID),
				Weight:      finalScore,
				Description: fmt.Sprintf("Coincidencia verificada en motor %s (fuente: %s)", a.Engine, nonEmpty(a.Source, "pipeline")),
			},
		}
	}

	a.ScoreBreakdown = &ScoreBreakdown{
		BaseScore:  finalScore,
		FinalScore: finalScore,
		Factors:    factors,
	}
}

func collectObservedEvidence(a *Alert) []string {
	var ev []string
	data := a.EventData

	if proc := firstNonEmpty(stringField(data, "process_name"), stringField(data, "name")); proc != "" {
		if pid := stringField(data, "pid"); pid != "" && pid != "0" {
			ev = append(ev, fmt.Sprintf("Proceso observado: %s (PID %s)", proc, pid))
		} else {
			ev = append(ev, fmt.Sprintf("Proceso observado: %s", proc))
		}
	}
	if path := stringField(data, "path"); path != "" {
		ev = append(ev, fmt.Sprintf("Ruta de imagen: %s", path))
	}
	if cmd := stringField(data, "command_line"); cmd != "" {
		if len(cmd) > 240 {
			cmd = cmd[:240] + "..."
		}
		ev = append(ev, fmt.Sprintf("Línea de comandos: %s", cmd))
	}
	if parent := firstNonEmpty(stringField(data, "parent_path"), stringField(data, "parent_name")); parent != "" {
		ev = append(ev, fmt.Sprintf("Proceso padre: %s", parent))
	}
	if user := stringField(data, "user"); user != "" {
		ev = append(ev, fmt.Sprintf("Usuario de ejecución: %s", user))
	}
	if sha := firstNonEmpty(stringField(data, "sha256"), stringField(data, "hash")); sha != "" {
		ev = append(ev, fmt.Sprintf("SHA-256 verificado: %s", sha))
	}
	if targetObj := stringField(data, "target_object"); targetObj != "" {
		ev = append(ev, fmt.Sprintf("Clave de registro afectada: %s", targetObj))
	} else if fp := stringField(data, "file_path"); fp != "" && fp != stringField(data, "path") {
		ev = append(ev, fmt.Sprintf("Fichero afectado: %s", fp))
	}
	if remote := stringField(data, "remote_address"); remote != "" {
		if port := stringField(data, "remote_port"); port != "" && port != "0" {
			ev = append(ev, fmt.Sprintf("Destino de red externo: %s:%s", remote, port))
		} else {
			ev = append(ev, fmt.Sprintf("Destino/consulta de red: %s", remote))
		}
	}
	if qn := stringField(data, "query_name"); qn != "" && qn != stringField(data, "remote_address") {
		ev = append(ev, fmt.Sprintf("Consulta DNS: %s", qn))
	}
	if a.IOCValue != "" {
		ev = append(ev, fmt.Sprintf("Indicador coincidente (%s): %s", nonEmpty(a.IOCType, "ioc"), a.IOCValue))
	}
	if attr, ok := data["pid_attributed"].(bool); ok {
		if attr {
			ev = append(ev, "Atribución de PID: determinista (kernel/ETW)")
		} else {
			ev = append(ev, "Atribución de PID: heurística (requiere confirmación antes de terminar proceso)")
		}
	}
	if len(ev) == 0 && a.EventID != "" {
		ev = append(ev, fmt.Sprintf("Evento registrado ID %s en host %s", a.EventID, a.HostID))
	}
	return ev
}

func classifyAlertActivity(a *Alert) string {
	sev := strings.ToLower(strings.TrimSpace(a.Severity))
	switch {
	case sev == "critical" || a.Score >= 80:
		return "malicious"
	case sev == "high" || a.Score >= 50:
		return "suspicious"
	case sev == "medium" || a.Score >= 25:
		return "anomalous"
	default:
		return "legitimate"
	}
}

func calibrateConfidence(a *Alert, evidenceCount int) (string, string) {
	method := strings.ToLower(strings.TrimSpace(a.DetectionMethod))
	sev := strings.ToLower(strings.TrimSpace(a.Severity))

	switch {
	case method == "sequence":
		return "very_high", "Secuencia multi-evento correlacionada en el mismo árbol de procesos y ventana temporal"
	case method == "yara" || method == "ioc":
		return "very_high", "Coincidencia criptográfica o de contenido verificada sobre artefacto observado"
	case method == "behavior" && sev == "critical":
		if attr, ok := a.EventData["pid_attributed"].(bool); ok && !attr {
			return "high", "Evidencia conductual crítica de cifrado/alteración verificada; PID inferido heurísticamente"
		}
		return "very_high", "Evidencia conductual crítica verificada con múltiples indicadores independientes"
	case (sev == "critical" || sev == "high") && evidenceCount >= 3:
		return "high", fmt.Sprintf("Regla de severidad %s respaldada por %d evidencias observadas en telemetría", sev, evidenceCount)
	case method == "ueba":
		return "medium", "Desviación estadística o de linaje respecto a la línea base aprendida en el endpoint"
	case sev == "medium":
		return "medium", "Patrón compatible con técnica adversaria que puede solaparse con administración dual-use"
	default:
		return "low", "Señal débil aislada que requiere correlación adicional antes de actuar"
	}
}

func derivePotentialImpact(a *Alert) string {
	joined := strings.ToLower(strings.Join(a.Tags, " ") + " " + a.Category + " " + a.RuleID)
	switch {
	case strings.Contains(joined, "t1486") || strings.Contains(joined, "t1490") || strings.Contains(joined, "ransom"):
		return "Cifrado destructivo de datos, eliminación de copias de respaldo e interrupción operativa crítica."
	case strings.Contains(joined, "credential_access") || strings.Contains(joined, "t1003") || strings.Contains(joined, "t1555"):
		return "Robo de credenciales privilegiadas o hashes de autenticación con riesgo de movimiento lateral."
	case strings.Contains(joined, "lateral_movement") || strings.Contains(joined, "t1021") || strings.Contains(joined, "t1047") || strings.Contains(joined, "t1569"):
		return "Propagación remota hacia otros servidores o estaciones del dominio corporativo."
	case strings.Contains(joined, "exfiltration") || strings.Contains(joined, "t1041"):
		return "Fuga no autorizada de información sensible hacia infraestructura externa."
	case strings.Contains(joined, "persistence") || strings.Contains(joined, "t1547") || strings.Contains(joined, "t1053") || strings.Contains(joined, "t1543") || strings.Contains(joined, "t1098"):
		return "Supervivencia del acceso adversario tras reinicios o rotación de sesiones."
	case strings.Contains(joined, "privilege_escalation") || strings.Contains(joined, "t1548"):
		return "Obtención de privilegios SYSTEM/root sobre el endpoint afectado."
	case strings.Contains(joined, "defense_evasion") || strings.Contains(joined, "t1562") || strings.Contains(joined, "t1036") || strings.Contains(joined, "t1218"):
		return "Evasión o degradación de controles defensivos y ejecución encubierta de carga útil."
	case strings.Contains(joined, "command_and_control") || strings.Contains(joined, "t1071"):
		return "Establecimiento de canal de mando y control (C2) remoto."
	default:
		return "Ejecución potencialmente no autorizada sobre el endpoint que requiere validación del analista."
	}
}

func deriveRecommendedActions(a *Alert) []string {
	var actions []string
	sev := strings.ToLower(strings.TrimSpace(a.Severity))
	pid := stringField(a.EventData, "pid")
	remote := stringField(a.EventData, "remote_address")
	path := firstNonEmpty(stringField(a.EventData, "path"), stringField(a.EventData, "file_path"))

	pidUnattributed := false
	if attr, ok := a.EventData["pid_attributed"].(bool); ok && !attr {
		pidUnattributed = true
	}

	if sev == "critical" {
		actions = append(actions, "Evaluar aislamiento de red del endpoint (isolate) preservando el canal mTLS de gestión")
	}
	if pid != "" && pid != "0" {
		if pidUnattributed {
			actions = append(actions, fmt.Sprintf("Verificar identidad del PID %s antes de suspender o terminar (atribución heurística)", pid))
		} else if sev == "critical" || sev == "high" {
			actions = append(actions, fmt.Sprintf("Terminar de forma controlada el proceso PID %s validando marca temporal anti-reciclaje (not_after)", pid))
		}
	}
	if path != "" && (sev == "critical" || sev == "high") {
		actions = append(actions, fmt.Sprintf("Poner en cuarentena reversible el binario/artefacto %s si no pertenece al sistema operativo", path))
	}
	if remote != "" {
		actions = append(actions, fmt.Sprintf("Bloquear comunicación hacia destino remoto %s en firewall del endpoint (acción reversible con unblock)", remote))
	}
	actions = append(actions, "Revisar eventos correlacionados del mismo árbol de procesos antes de cerrar o crear una exclusión acotada")
	return actions
}

func stringField(m map[string]interface{}, key string) string {
	if len(m) == 0 {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s := strings.TrimSpace(fmt.Sprintf("%v", v))
	if s == "<nil>" {
		return ""
	}
	return s
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
