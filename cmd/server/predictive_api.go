package main

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/aiadversary"
	"sentinel/pkg/server/aisoc"
	"sentinel/pkg/server/attackgraph"
	"sentinel/pkg/server/deception"
	"sentinel/pkg/server/enterprise"
	"sentinel/pkg/server/protection"
	"sentinel/pkg/server/radar"
	"sentinel/pkg/server/surface"
	"sentinel/pkg/server/vuln"
)

// PredictiveServer exposes the unified predictive EDR/XDR capabilities
// (P2 Exposure & Attack Path Graph, P3 AI Adversary/Deception/Radar/Protection,
// P4 Multi-Agent AI SOC, P5 Enterprise Approvals & Prometheus metrics).
type PredictiveServer struct {
	vulnEngine  *vuln.Engine
	surfaceEng  *surface.Engine
	attackGraph *attackgraph.Graph
	adversary   *aiadversary.Detector
	deception   *deception.Manager
	protection  *protection.Engine
	aisocCoord  *aisoc.Coordinator
	approvals   *enterprise.ApprovalManager
}

func NewPredictiveServer() *PredictiveServer {
	return &PredictiveServer{
		vulnEngine:  vuln.NewEngine(),
		surfaceEng:  surface.NewEngine(),
		attackGraph: attackgraph.NewGraph(),
		adversary:   aiadversary.NewDetector(0),
		deception:   deception.NewManager(),
		protection:  protection.NewEngine(),
		aisocCoord:  aisoc.NewCoordinator(),
		approvals:   enterprise.NewApprovalManager(),
	}
}

func (ps *PredictiveServer) SetupRoutes(api *gin.RouterGroup) {
	if ps == nil {
		return
	}
	pred := api.Group("/predictive")
	{
		pred.GET("/posture", ps.GetPosture)
		pred.GET("/exposures", ps.ListExposures)
		pred.GET("/patch-diffs", ps.ListPatchDiffs)
		pred.GET("/surface", ps.GetSurface)
		pred.GET("/surface/drift", ps.GetSurfaceDrift)
		pred.GET("/attack-paths", ps.GetAttackPaths)
		pred.POST("/attack-paths/simulate", ps.SimulateAttackPathMitigation)
		pred.GET("/adversary", ps.GetAdversaryFindings)
		pred.GET("/deception", ps.GetDeception)
		pred.POST("/deception/deploy", requireAdmin(), ps.DeployDeception)
		pred.DELETE("/deception/:id", requireAdmin(), ps.RemoveDeception)
		pred.GET("/radar", ps.GetRadar)
		pred.GET("/mitigations", ps.ListMitigations)
		pred.POST("/mitigations/:id/approve", requireAdmin(), ps.ApproveMitigation)
		pred.POST("/mitigations/:id/rollback", requireAdmin(), ps.RollbackMitigation)
	}

	ai := api.Group("/aisoc")
	{
		ai.GET("/status", ps.GetAISOCStatus)
		ai.POST("/investigate", ps.RunAISOCInvestigation)
		ai.GET("/investigations", ps.ListAISOCInvestigations)
	}

	ent := api.Group("/enterprise")
	{
		ent.GET("/approvals", ps.ListApprovals)
		ent.POST("/approvals/:id/decide", requireAdmin(), ps.DecideApproval)
		ent.GET("/metrics", ps.GetPrometheusMetrics)
	}
}

func (ps *PredictiveServer) GetPosture(c *gin.Context) {
	paths := ps.attackGraph.ComputePaths(nil)
	decoys, ints := ps.deception.Snapshot()
	c.JSON(http.StatusOK, gin.H{
		"vulnerabilities": ps.vulnEngine.Summary(),
		"attack_paths":    len(paths),
		"surface_hosts":   len(ps.surfaceEng.ListSnapshots()),
		"surface_drifts":  len(ps.surfaceEng.ListDrifts("")),
		"adversary":       len(ps.adversary.ListFindings()),
		"decoys_active":   len(decoys),
		"decoy_hits":      len(ints),
		"aisoc":           ps.aisocCoord.Status(),
	})
}

func (ps *PredictiveServer) ListExposures(c *gin.Context) {
	hostID := c.Query("host_id")
	c.JSON(http.StatusOK, gin.H{"exposures": ps.vulnEngine.ListExposures(hostID)})
}

func (ps *PredictiveServer) ListPatchDiffs(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"signals": ps.vulnEngine.ListPatchSignals()})
}

func (ps *PredictiveServer) GetSurface(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"snapshots": ps.surfaceEng.ListSnapshots()})
}

func (ps *PredictiveServer) GetSurfaceDrift(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"drifts": ps.surfaceEng.ListDrifts(c.Query("host_id"))})
}

func (ps *PredictiveServer) GetAttackPaths(c *gin.Context) {
	nodes, edges := ps.attackGraph.Snapshot()
	paths := ps.attackGraph.ComputePaths(nil)
	c.JSON(http.StatusOK, gin.H{
		"nodes":       nodes,
		"edges":       edges,
		"paths":       paths,
		"chokepoints": ps.attackGraph.RankChokepoints(paths),
	})
}

func (ps *PredictiveServer) SimulateAttackPathMitigation(c *gin.Context) {
	var body struct {
		NodeID string `json:"node_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.NodeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "node_id is required"})
		return
	}
	c.JSON(http.StatusOK, ps.attackGraph.SimulateMitigation(body.NodeID))
}

func (ps *PredictiveServer) GetAdversaryFindings(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"findings": ps.adversary.ListFindings()})
}

func (ps *PredictiveServer) GetDeception(c *gin.Context) {
	decoys, ints := ps.deception.Snapshot()
	c.JSON(http.StatusOK, gin.H{"decoys": decoys, "interactions": ints})
}

func (ps *PredictiveServer) DeployDeception(c *gin.Context) {
	var body struct {
		HostID  string `json:"host_id"`
		Kind    string `json:"kind"`
		Path    string `json:"path"`
		TokenID string `json:"token_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.HostID == "" || body.Path == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "host_id and path are required"})
		return
	}
	if body.Kind == "" {
		body.Kind = "ransom_canary"
	}
	c.JSON(http.StatusCreated, ps.deception.Register(body.HostID, body.Kind, body.Path, body.TokenID))
}

func (ps *PredictiveServer) RemoveDeception(c *gin.Context) {
	if !ps.deception.Remove(c.Param("id")) {
		c.JSON(http.StatusNotFound, gin.H{"error": "decoy not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "removed"})
}

func (ps *PredictiveServer) GetRadar(c *gin.Context) {
	_, ints := ps.deception.Snapshot()
	recs := radar.Evaluate(radar.Inputs{
		Exposures:    ps.vulnEngine.ListExposures(""),
		AttackPaths:  ps.attackGraph.ComputePaths(nil),
		Adversary:    ps.adversary.ListFindings(),
		Interactions: ints,
	})
	c.JSON(http.StatusOK, gin.H{"recommendations": recs})
}

func (ps *PredictiveServer) ListMitigations(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"mitigations": ps.protection.List()})
}

func (ps *PredictiveServer) ApproveMitigation(c *gin.Context) {
	approver := c.GetString("username")
	if approver == "" {
		approver = "admin"
	}
	m, err := ps.protection.ApproveAndActivate(c.Param("id"), approver)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, m)
}

func (ps *PredictiveServer) RollbackMitigation(c *gin.Context) {
	m, err := ps.protection.Rollback(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, m)
}

func (ps *PredictiveServer) GetAISOCStatus(c *gin.Context) {
	c.JSON(http.StatusOK, ps.aisocCoord.Status())
}

func (ps *PredictiveServer) RunAISOCInvestigation(c *gin.Context) {
	var req aisoc.InvestigationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, ps.aisocCoord.Investigate(req))
}

func (ps *PredictiveServer) ListAISOCInvestigations(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"investigations": ps.aisocCoord.ListInvestigations()})
}

func (ps *PredictiveServer) ListApprovals(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"approvals": ps.approvals.List()})
}

func (ps *PredictiveServer) DecideApproval(c *gin.Context) {
	var body struct {
		Approve bool `json:"approve"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	actor := c.GetString("username")
	if actor == "" {
		actor = "admin"
	}
	res, err := ps.approvals.Decide(c.Param("id"), actor, body.Approve)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (ps *PredictiveServer) GetPrometheusMetrics(c *gin.Context) {
	paths := ps.attackGraph.ComputePaths(nil)
	decoys, _ := ps.deception.Snapshot()
	txt := enterprise.RenderPrometheusMetrics(
		len(ps.vulnEngine.ListExposures("")),
		len(ps.surfaceEng.ListDrifts("")),
		len(paths),
		len(ps.adversary.ListFindings()),
		len(decoys),
		len(ps.aisocCoord.ListInvestigations()),
	)
	c.Data(http.StatusOK, "text/plain; version=0.0.4", []byte(txt))
}
