package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/benchmark"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enterprise"
	"sentinel/pkg/server/rollout"
	"sentinel/pkg/server/siem"
	"sentinel/pkg/server/soar"
	"sentinel/pkg/server/storage"
	"sentinel/pkg/server/storyline"
	"sentinel/pkg/server/xdr/cloud"
	"sentinel/pkg/server/xdr/identity"
	"sentinel/pkg/server/xdr/zerotrust"
)

const maxXDRBodyBytes = 4 << 20 // 4 MiB

// ApexServer unifies Phase 3–5 capabilities: S-KQL SIEM, Unified Storyline,
// Executable SOAR, Multi-Domain XDR (ITDR, Cloud/K8s, Zero Trust), Canary Rollouts,
// Hash-Chained Audit, Multi-Tenant MSSP, TOTP MFA, Compliance, and MITRE/FPR Benchmark.
type ApexServer struct {
	server         *Server
	responseServer *ResponseServer
	chClient       *storage.ClickHouseClient
	siemRules      *siem.RuleManager
	storylines     *storyline.Builder
	soarEngine     *soar.Engine
	identityEng    *identity.Engine
	cloudEng       *cloud.Engine
	zeroTrust      *zerotrust.Engine
	rolloutMgr     *rollout.Manager
	auditChain     *enterprise.HashChainedAuditLog
	tenants        *enterprise.TenantManager
	approvals      *enterprise.ApprovalManager
	lastScorecard  *benchmark.Scorecard
	tlsEnabled     bool
	signingEnabled bool
	postgresOn     bool
}

type apexSOARExecutor struct {
	rs    *ResponseServer
	idEng *identity.Engine
	audit *enterprise.HashChainedAuditLog
}

func (e *apexSOARExecutor) ExecuteAction(ctx context.Context, action string, params map[string]string, ev soar.EventContext) (string, error) {
	if e.audit != nil {
		e.audit.Append("soar-engine", action, firstNonEmptyStr(ev.HostID, ev.User), ev.AlertID)
	}
	switch action {
	case "revoke_identity_session":
		if e.idEng != nil && ev.User != "" {
			e.idEng.MarkAction(ev.User, "revoke_session")
			return fmt.Sprintf("identity sessions revoked for %s", ev.User), nil
		}
		return "no identity user specified", nil
	case "require_mfa":
		if e.idEng != nil && ev.User != "" {
			e.idEng.MarkAction(ev.User, "require_mfa")
			return fmt.Sprintf("MFA step-up required for %s", ev.User), nil
		}
		return "no identity user specified", nil
	case "terminate", "isolate", "memory_scan", "rollback_ransomware", "block_ip":
		if e.rs == nil {
			return "", fmt.Errorf("response server unavailable for action %s", action)
		}
		hostID := strings.TrimSpace(ev.HostID)
		if hostID == "" {
			return "", fmt.Errorf("host_id required for action %s", action)
		}
		mapped := action
		targetID := hostID
		if action == "block_ip" {
			mapped = "block"
			targetID = ev.RemoteIP
		} else if action == "terminate" && ev.PID != "" {
			targetID = ev.PID
		}
		actionID := fmt.Sprintf("soar_%d", time.Now().UnixNano())
		status, msg := e.rs.dispatchConfirmedAndWait(ctx, actionID, hostID, mapped, actionDispatchParams{
			TargetID:   targetID,
			TargetType: "host",
			AlertID:    ev.AlertID,
		}, "SOAR automated step: "+action, 15*time.Second)
		if status != "completed" {
			return msg, fmt.Errorf("action %s status=%s: %s", mapped, status, msg)
		}
		return msg, nil
	default:
		return "", fmt.Errorf("unsupported SOAR action %q", action)
	}
}

// NewApexServer wires all v2.0 Apex subsystems together.
func NewApexServer(s *Server, rs *ResponseServer, ch *storage.ClickHouseClient, tlsEnabled, signingEnabled, postgresOn bool) *ApexServer {
	var apr *enterprise.ApprovalManager
	if s != nil && s.predictiveServer != nil {
		apr = s.predictiveServer.approvals
	}
	if apr == nil {
		apr = enterprise.NewApprovalManager()
	}
	audit := enterprise.NewHashChainedAuditLog()
	idEng := identity.NewEngine()
	exec := &apexSOARExecutor{rs: rs, idEng: idEng, audit: audit}
	sc := benchmark.RunSuite()
	audit.Append("system", "apex_startup", "server", "Sentinel v2.0 Apex initialized; benchmark="+sc.Grade)

	return &ApexServer{
		server:         s,
		responseServer: rs,
		chClient:       ch,
		siemRules:      siem.NewRuleManager(),
		storylines:     storyline.NewBuilder(),
		soarEngine:     soar.NewEngine(exec, apr, soar.NewWebhookConnector("")),
		identityEng:    idEng,
		cloudEng:       cloud.NewEngine(),
		zeroTrust:      zerotrust.NewEngine(),
		rolloutMgr:     rollout.NewManager(),
		auditChain:     audit,
		tenants:        enterprise.NewTenantManager(),
		approvals:      apr,
		lastScorecard:  &sc,
		tlsEnabled:     tlsEnabled,
		signingEnabled: signingEnabled,
		postgresOn:     postgresOn,
	}
}

// SetupRoutes registers all v2.0 Apex REST endpoints under /api/v1.
func (a *ApexServer) SetupRoutes(api *gin.RouterGroup) {
	// --- Next-Gen SIEM (S-KQL) ---
	api.POST("/siem/query", a.handleSIEMQuery)
	api.GET("/siem/rules", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"rules": a.siemRules.List()})
	})
	api.POST("/siem/rules", a.handleSIEMRuleUpsert)
	api.DELETE("/siem/rules/:id", func(c *gin.Context) {
		if !a.siemRules.Delete(c.Param("id")) {
			c.JSON(http.StatusNotFound, gin.H{"error": "SIEM rule not found"})
			return
		}
		a.auditChain.Append(c.ClientIP(), "siem_rule_delete", c.Param("id"), "")
		c.JSON(http.StatusOK, gin.H{"deleted": c.Param("id")})
	})
	api.POST("/siem/rules/:id/run", a.handleSIEMRuleRun)

	// --- Unified Storyline ---
	api.GET("/storylines", a.handleListStorylines)

	// --- Executable SOAR ---
	api.GET("/soar/playbooks", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"playbooks": a.soarEngine.ListPlaybooks()})
	})
	api.POST("/soar/playbooks", a.handleSOARUpsertPlaybook)
	api.POST("/soar/playbooks/:id/execute", a.handleSOARExecute)
	api.GET("/soar/runs", func(c *gin.Context) {
		limit, _ := strconv.Atoi(c.Query("limit"))
		c.JSON(http.StatusOK, gin.H{"runs": a.soarEngine.ListRuns(limit)})
	})
	api.POST("/soar/runs/:id/resume", a.handleSOARResume)

	// --- XDR: Identity (ITDR), Cloud/K8s, Zero Trust ---
	api.POST("/xdr/identity/ingest/:provider", a.handleIdentityIngest)
	api.GET("/xdr/identity/profiles", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"profiles": a.identityEng.Profiles(),
			"alerts":   a.identityEng.Alerts(50),
		})
	})
	api.POST("/xdr/identity/users/:user/action", a.handleIdentityAction)

	api.POST("/xdr/cloud/ingest/:provider", a.handleCloudIngest)
	api.GET("/xdr/cloud/findings", func(c *gin.Context) {
		limit, _ := strconv.Atoi(c.Query("limit"))
		c.JSON(http.StatusOK, gin.H{"findings": a.cloudEng.Findings(limit)})
	})

	api.GET("/xdr/zerotrust/assessments", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"assessments": a.zeroTrust.List()})
	})
	api.POST("/xdr/zerotrust/evaluate", a.handleZeroTrustEvaluate)

	// --- Zero-BSOD Canary Rollouts ---
	api.GET("/rollout/status", func(c *gin.Context) {
		c.JSON(http.StatusOK, a.rolloutMgr.Snapshot())
	})
	api.POST("/rollout/rings", a.handleRolloutAssignRing)
	api.POST("/rollout/campaigns", a.handleRolloutStartCampaign)
	api.POST("/rollout/advance", func(c *gin.Context) {
		camp, err := a.rolloutMgr.AdvanceStage()
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		a.auditChain.Append(c.ClientIP(), "rollout_advance", camp.TargetVersion, camp.ActiveStage)
		c.JSON(http.StatusOK, camp)
	})
	api.POST("/rollout/health", a.handleRolloutHealth)

	// --- Enterprise Governance (Hash-Chained Audit, Tenants, MFA, Compliance) ---
	api.GET("/enterprise/audit", func(c *gin.Context) {
		limit, _ := strconv.Atoi(c.Query("limit"))
		intact, brokenSeq := a.auditChain.VerifyChain()
		c.JSON(http.StatusOK, gin.H{
			"intact":     intact,
			"broken_seq": brokenSeq,
			"entries":    a.auditChain.List(limit),
		})
	})
	api.GET("/enterprise/audit/verify", func(c *gin.Context) {
		intact, brokenSeq := a.auditChain.VerifyChain()
		c.JSON(http.StatusOK, gin.H{"intact": intact, "broken_seq": brokenSeq})
	})
	api.GET("/enterprise/tenants", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"tenants": a.tenants.List()})
	})
	api.POST("/enterprise/tenants", a.handleTenantUpsert)
	api.GET("/enterprise/compliance", func(c *gin.Context) {
		intact, _ := a.auditChain.VerifyChain()
		scores := enterprise.EvaluateCompliance(enterprise.ComplianceSignals{
			MTLSEnabled:      a.tlsEnabled,
			SigningEnabled:   a.signingEnabled,
			AntiTamperActive: true,
			RollbackEnabled:  true,
			AuditChainIntact: intact,
			ITDREnabled:      true,
			SIEMEnabled:      true,
			SOAREnabled:      true,
			MFAEnabled:       true,
			PostgresEnabled:  a.postgresOn,
		})
		c.JSON(http.StatusOK, gin.H{"frameworks": scores})
	})
	api.POST("/enterprise/mfa/enroll", func(c *gin.Context) {
		secret, err := enterprise.GenerateTOTPSecret()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"secret": secret, "issuer": "AlcazabaEDR"})
	})
	api.POST("/enterprise/mfa/verify", func(c *gin.Context) {
		var req struct {
			Secret string `json:"secret" binding:"required"`
			Code   string `json:"code" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"valid": enterprise.VerifyTOTPCode(req.Secret, req.Code, time.Now())})
	})

	// --- Endpoint Apex Actions ---
	api.POST("/agents/:host_id/rollback", func(c *gin.Context) {
		a.dispatchApexAgentAction(c, "rollback_ransomware")
	})
	api.POST("/agents/:host_id/memscan", func(c *gin.Context) {
		a.dispatchApexAgentAction(c, "memory_scan")
	})
	api.GET("/agents/:host_id/apex", func(c *gin.Context) {
		a.dispatchApexAgentAction(c, "apex_status")
	})

	// --- Automated MITRE ATT&CK & FPR Benchmark ---
	api.GET("/benchmark/scorecard", func(c *gin.Context) {
		c.JSON(http.StatusOK, a.lastScorecard)
	})
	api.POST("/benchmark/run", func(c *gin.Context) {
		sc := benchmark.RunSuite()
		a.lastScorecard = &sc
		a.auditChain.Append(c.ClientIP(), "benchmark_run", "suite", fmt.Sprintf("grade=%s tpr=%.2f fpr=%.2f", sc.Grade, sc.TPR, sc.FPR))
		c.JSON(http.StatusOK, sc)
	})
}

func (a *ApexServer) alertRows(ctx context.Context) []map[string]any {
	if a.chClient == nil {
		return nil
	}
	records, err := a.chClient.GetRecentAlerts(ctx, "", 500)
	if err != nil {
		return nil
	}
	rows := make([]map[string]any, 0, len(records))
	for _, r := range records {
		rows = append(rows, map[string]any{
			"alert_id":         r.AlertID,
			"host_id":          r.HostID,
			"severity":         r.Severity,
			"title":            r.Title,
			"description":      r.Description,
			"detection_type":   r.DetectionType,
			"rule_id":          r.RuleID,
			"score":            r.Score,
			"timestamp":        r.Timestamp,
			"status":           r.Status,
			"detection_method": r.DetectionMethod,
			"source":           r.Source,
			"engine":           r.Engine,
		})
	}
	return rows
}

func (a *ApexServer) handleSIEMQuery(c *gin.Context) {
	var req struct {
		Query string `json:"query" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	q, err := siem.Parse(req.Query)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	sqlText, err := siem.CompileToClickHouseSQL(q)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var rows []map[string]any
	if q.Source == "alerts" {
		rows, _ = siem.EvalInMemory(q, a.alertRows(c.Request.Context()), time.Now())
	}
	c.JSON(http.StatusOK, gin.H{
		"source": q.Source,
		"sql":    sqlText,
		"count":  len(rows),
		"rows":   rows,
	})
}

func (a *ApexServer) handleSIEMRuleUpsert(c *gin.Context) {
	var r siem.SavedRule
	if err := c.ShouldBindJSON(&r); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	saved, err := a.siemRules.Upsert(r)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	a.auditChain.Append(c.ClientIP(), "siem_rule_upsert", saved.ID, saved.Name)
	c.JSON(http.StatusOK, saved)
}

func (a *ApexServer) handleSIEMRuleRun(c *gin.Context) {
	res, err := a.siemRules.EvaluateRule(c.Param("id"), a.alertRows(c.Request.Context()), time.Now())
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (a *ApexServer) handleListStorylines(c *gin.Context) {
	var records []storage.AlertRecord
	if a.chClient != nil {
		records, _ = a.chClient.GetRecentAlerts(c.Request.Context(), c.Query("host_id"), 500)
	}
	var extra []storyline.ExternalSignal
	for _, ia := range a.identityEng.Alerts(50) {
		extra = append(extra, storyline.ExternalSignal{
			ID: ia.ID, Domain: "identity", User: ia.User, RemoteIP: ia.SourceIP,
			Title: ia.Title, Severity: ia.Severity, MITRE: []string{ia.MITRE}, Timestamp: ia.Timestamp,
		})
	}
	for _, cf := range a.cloudEng.Findings(50) {
		extra = append(extra, storyline.ExternalSignal{
			ID: cf.ID, Domain: "cloud", User: cf.Actor,
			Title: cf.Title, Severity: cf.Severity, MITRE: []string{cf.MITRE}, Timestamp: cf.Timestamp,
		})
	}
	lines := a.storylines.BuildFromAlerts(records, extra)
	c.JSON(http.StatusOK, gin.H{"storylines": lines, "count": len(lines)})
}

func (a *ApexServer) handleSOARUpsertPlaybook(c *gin.Context) {
	var pb soar.Playbook
	if err := c.ShouldBindJSON(&pb); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	saved, err := a.soarEngine.UpsertPlaybook(pb)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	a.auditChain.Append(c.ClientIP(), "soar_playbook_upsert", saved.ID, saved.Name)
	c.JSON(http.StatusOK, saved)
}

func (a *ApexServer) handleSOARExecute(c *gin.Context) {
	var req struct {
		DryRun  bool              `json:"dry_run"`
		Context soar.EventContext `json:"context"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	run, err := a.soarEngine.Execute(c.Request.Context(), c.Param("id"), req.Context, req.DryRun)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	a.auditChain.Append(c.ClientIP(), "soar_execute", c.Param("id"), run.Status)
	c.JSON(http.StatusOK, run)
}

func (a *ApexServer) handleSOARResume(c *gin.Context) {
	var req struct {
		Approved bool `json:"approved"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	run, err := a.soarEngine.ResumeAfterApproval(c.Request.Context(), c.Param("id"), req.Approved)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	a.auditChain.Append(c.ClientIP(), "soar_resume", run.RunID, run.Status)
	c.JSON(http.StatusOK, run)
}

func (a *ApexServer) handleIdentityIngest(c *gin.Context) {
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxXDRBodyBytes))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	events, err := identity.ParseGenericJSON(c.Param("provider"), body)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var allAlerts []identity.IdentityAlert
	for _, ev := range events {
		allAlerts = append(allAlerts, a.identityEng.Ingest(ev)...)
	}
	c.JSON(http.StatusAccepted, gin.H{
		"ingested": len(events),
		"alerts":   allAlerts,
	})
}

func (a *ApexServer) handleIdentityAction(c *gin.Context) {
	var req struct {
		Action string `json:"action" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	prof := a.identityEng.MarkAction(c.Param("user"), req.Action)
	a.auditChain.Append(c.ClientIP(), "identity_"+req.Action, c.Param("user"), "")
	c.JSON(http.StatusOK, prof)
}

func (a *ApexServer) handleCloudIngest(c *gin.Context) {
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxXDRBodyBytes))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	events, err := cloud.ParseEventsJSON(c.Param("provider"), body)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var all []cloud.CloudFinding
	for _, ev := range events {
		all = append(all, a.cloudEng.Ingest(ev)...)
	}
	c.JSON(http.StatusAccepted, gin.H{
		"ingested": len(events),
		"findings": all,
	})
}

func (a *ApexServer) handleZeroTrustEvaluate(c *gin.Context) {
	var in zerotrust.PostureInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	res := a.zeroTrust.Evaluate(in)
	c.JSON(http.StatusOK, res)
}

func (a *ApexServer) handleRolloutAssignRing(c *gin.Context) {
	var req struct {
		HostID string `json:"host_id" binding:"required"`
		Ring   string `json:"ring" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := a.rolloutMgr.AssignRing(req.HostID, req.Ring); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	a.auditChain.Append(c.ClientIP(), "rollout_assign_ring", req.HostID, req.Ring)
	c.JSON(http.StatusOK, a.rolloutMgr.Snapshot())
}

func (a *ApexServer) handleRolloutStartCampaign(c *gin.Context) {
	var req struct {
		TargetVersion  string  `json:"target_version" binding:"required"`
		MaxFailureRate float64 `json:"max_failure_rate"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	camp, err := a.rolloutMgr.StartCampaign(req.TargetVersion, req.MaxFailureRate)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	a.auditChain.Append(c.ClientIP(), "rollout_start", camp.TargetVersion, camp.ActiveStage)
	c.JSON(http.StatusOK, camp)
}

func (a *ApexServer) handleRolloutHealth(c *gin.Context) {
	var req struct {
		HostID   string `json:"host_id" binding:"required"`
		Version  string `json:"version" binding:"required"`
		Healthy  bool   `json:"healthy"`
		ErrorMsg string `json:"error_msg"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, a.rolloutMgr.ReportHostHealth(req.HostID, req.Version, req.Healthy, req.ErrorMsg))
}

func (a *ApexServer) handleTenantUpsert(c *gin.Context) {
	var t enterprise.Tenant
	if err := c.ShouldBindJSON(&t); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	saved, err := a.tenants.Upsert(t)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	a.auditChain.Append(c.ClientIP(), "tenant_upsert", saved.ID, saved.Name)
	c.JSON(http.StatusOK, saved)
}

func (a *ApexServer) dispatchApexAgentAction(c *gin.Context, action string) {
	if a.responseServer == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "response server unavailable"})
		return
	}
	hostID := c.Param("host_id")
	actionID := fmt.Sprintf("apex_%d", time.Now().UnixNano())
	status, msg := a.responseServer.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, action, actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "apex",
	}, "Apex action: "+action, 20*time.Second)
	code := http.StatusOK
	if status != "completed" {
		code = http.StatusBadGateway
		if status == "no_agent" {
			code = http.StatusConflict
		}
	}
	c.JSON(code, gin.H{"action": action, "host_id": hostID, "status": status, "result": msg})
}

// ObserveAlert feeds live EDR alerts into SOAR matching without blocking ingestion.
func (a *ApexServer) ObserveAlert(alert detection.Alert) {
	if a == nil || a.soarEngine == nil {
		return
	}
	ev := soar.EventContext{
		AlertID:  alert.ID,
		RuleID:   alert.RuleID,
		Title:    alert.RuleTitle,
		Severity: alert.Severity,
		Source:   alert.Source,
		HostID:   alert.HostID,
	}
	// Automatic alert-triggered playbooks run in dry-run by default until operators enable live mode.
	for _, pb := range a.soarEngine.MatchPlaybooks(ev) {
		_, _ = a.soarEngine.Execute(context.Background(), pb.ID, ev, true)
	}
}
