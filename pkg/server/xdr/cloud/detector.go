package cloud

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// CloudEvent normalizes AWS CloudTrail, Azure Activity, GCP Audit, and Kubernetes Audit records.
type CloudEvent struct {
	Provider      string            `json:"provider"` // aws | azure | gcp | k8s
	EventName     string            `json:"event_name"`
	Actor         string            `json:"actor"`
	Resource      string            `json:"resource,omitempty"`
	Namespace     string            `json:"namespace,omitempty"`
	SourceIP      string            `json:"source_ip,omitempty"`
	MFAUsed       bool              `json:"mfa_used,omitempty"`
	Privileged    bool              `json:"privileged,omitempty"`
	HostPathMount string            `json:"host_path_mount,omitempty"`
	PolicyPublic  bool              `json:"policy_public,omitempty"`
	RoleName      string            `json:"role_name,omitempty"`
	TargetUser    string            `json:"target_user,omitempty"`
	Extra         map[string]string `json:"extra,omitempty"`
	Timestamp     time.Time         `json:"timestamp"`
}

// CloudFinding describes a detected cloud or Kubernetes security threat.
type CloudFinding struct {
	ID          string    `json:"id"`
	RuleID      string    `json:"rule_id"`
	Provider    string    `json:"provider"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"` // medium | high | critical
	Actor       string    `json:"actor"`
	Resource    string    `json:"resource,omitempty"`
	MITRE       string    `json:"mitre"`
	Description string    `json:"description"`
	Timestamp   time.Time `json:"timestamp"`
}

// Engine evaluates Cloud and Kubernetes audit events.
type Engine struct {
	mu       sync.Mutex
	findings []CloudFinding
	maxItems int
}

// NewEngine creates a new Cloud/K8s XDR detector.
func NewEngine() *Engine {
	return &Engine{maxItems: 500}
}

// Ingest inspects a normalized CloudEvent and returns any detected findings.
func (e *Engine) Ingest(ev CloudEvent) []CloudFinding {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	name := strings.ToLower(strings.TrimSpace(ev.EventName))
	role := strings.ToLower(strings.TrimSpace(ev.RoleName))
	prov := strings.ToLower(strings.TrimSpace(ev.Provider))

	var out []CloudFinding
	add := func(ruleID, title, sev, mitre, desc string) {
		h := sha256.Sum256([]byte(ruleID + "|" + ev.Actor + "|" + ev.Resource + "|" + ev.Timestamp.Format(time.RFC3339Nano)))
		out = append(out, CloudFinding{
			ID:          "cld_" + hex.EncodeToString(h[:6]),
			RuleID:      ruleID,
			Provider:    prov,
			Title:       title,
			Severity:    sev,
			Actor:       ev.Actor,
			Resource:    ev.Resource,
			MITRE:       mitre,
			Description: desc,
			Timestamp:   ev.Timestamp,
		})
	}

	switch prov {
	case "aws":
		switch {
		case name == "stoplogging" || name == "deletetrail":
			add("cloud/aws_trail_tamper", "AWS CloudTrail Logging Disabled", "critical", "T1562.008",
				fmt.Sprintf("Actor %s invoked %s on %s", ev.Actor, ev.EventName, ev.Resource))
		case (name == "attachuserpolicy" || name == "putuserpolicy" || name == "attachrolepolicy") && strings.Contains(role, "administratoraccess"):
			add("cloud/aws_iam_admin_grant", "AWS IAM AdministratorAccess Granted", "critical", "T1098",
				fmt.Sprintf("Actor %s granted AdministratorAccess to %s", ev.Actor, ev.TargetUser))
		case name == "createaccesskey" && ev.TargetUser != "" && !strings.EqualFold(ev.TargetUser, ev.Actor):
			add("cloud/aws_cross_user_key", "AWS IAM Access Key Created for Another User", "high", "T1098.001",
				fmt.Sprintf("Actor %s created access key for %s", ev.Actor, ev.TargetUser))
		case name == "putbucketpolicy" && ev.PolicyPublic:
			add("cloud/aws_s3_public", "AWS S3 Bucket Exposed Publicly", "high", "T1530",
				fmt.Sprintf("Actor %s applied public policy to S3 bucket %s", ev.Actor, ev.Resource))
		case name == "consolelogin" && strings.EqualFold(ev.Actor, "root") && !ev.MFAUsed:
			add("cloud/aws_root_no_mfa", "AWS Root Console Login Without MFA", "critical", "T1078.004",
				fmt.Sprintf("Root console sign-in from %s without MFA", ev.SourceIP))
		}

	case "azure", "gcp":
		switch {
		case strings.Contains(name, "delete") && (strings.Contains(name, "log") || strings.Contains(name, "sink") || strings.Contains(name, "diagnosticsetting")):
			add("cloud/audit_sink_deleted", "Cloud Audit Log Sink Deleted", "critical", "T1562.008",
				fmt.Sprintf("Actor %s deleted audit logging resource %s on %s", ev.Actor, ev.Resource, prov))
		case strings.Contains(role, "owner") || strings.Contains(role, "global administrator"):
			add("cloud/iam_owner_grant", "Cloud Owner/GlobalAdmin Role Assigned", "critical", "T1098",
				fmt.Sprintf("Actor %s assigned %s on %s", ev.Actor, ev.RoleName, prov))
		case strings.Contains(name, "createserviceaccountkey"):
			add("cloud/gcp_sa_key_created", "GCP Service Account Key Created", "high", "T1098.001",
				fmt.Sprintf("Actor %s created persistent service account key for %s", ev.Actor, ev.Resource))
		}

	case "k8s", "kubernetes":
		switch {
		case ev.Privileged:
			add("k8s/privileged_pod", "Kubernetes Privileged Container Deployed", "critical", "T1611",
				fmt.Sprintf("Actor %s created privileged container %s in namespace %s", ev.Actor, ev.Resource, ev.Namespace))
		case isSensitiveHostPath(ev.HostPathMount):
			add("k8s/sensitive_hostpath", "Kubernetes Sensitive HostPath Mount", "high", "T1611",
				fmt.Sprintf("Actor %s mounted %s into %s (%s)", ev.Actor, ev.HostPathMount, ev.Resource, ev.Namespace))
		case strings.Contains(role, "cluster-admin"):
			add("k8s/cluster_admin_binding", "Kubernetes cluster-admin Role Binding Created", "critical", "T1098",
				fmt.Sprintf("Actor %s bound cluster-admin to %s", ev.Actor, ev.TargetUser))
		case strings.Contains(name, "secrets") && strings.EqualFold(ev.Namespace, "kube-system"):
			add("k8s/kube_system_secret_read", "Kubernetes kube-system Secrets Accessed", "high", "T1552.007",
				fmt.Sprintf("Actor %s accessed secrets in kube-system (%s)", ev.Actor, ev.Resource))
		case name == "pods/exec" && (strings.EqualFold(ev.Namespace, "kube-system") || strings.EqualFold(ev.Namespace, "default")):
			add("k8s/pod_exec", "Kubernetes Pod Exec Session Detected", "medium", "T1609",
				fmt.Sprintf("Actor %s executed command inside pod %s (%s)", ev.Actor, ev.Resource, ev.Namespace))
		}
	}

	if len(out) > 0 {
		e.mu.Lock()
		e.findings = append(e.findings, out...)
		if len(e.findings) > e.maxItems {
			e.findings = e.findings[len(e.findings)-e.maxItems:]
		}
		e.mu.Unlock()
	}
	return out
}

// Findings returns recent Cloud/K8s findings newest-first.
func (e *Engine) Findings(limit int) []CloudFinding {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]CloudFinding, 0, min(len(e.findings), limit))
	for i := len(e.findings) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, e.findings[i])
	}
	return out
}

// ParseEventsJSON decodes a single CloudEvent or array payload.
func ParseEventsJSON(provider string, body []byte) ([]CloudEvent, error) {
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		var list []CloudEvent
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, err
		}
		for i := range list {
			if list[i].Provider == "" {
				list[i].Provider = provider
			}
		}
		return list, nil
	}
	var single CloudEvent
	if err := json.Unmarshal(body, &single); err != nil {
		return nil, err
	}
	if single.Provider == "" {
		single.Provider = provider
	}
	return []CloudEvent{single}, nil
}

func isSensitiveHostPath(p string) bool {
	p = strings.TrimSpace(strings.ToLower(p))
	if p == "" {
		return false
	}
	return p == "/" || strings.HasPrefix(p, "/etc") || strings.Contains(p, "docker.sock") ||
		strings.Contains(p, "containerd.sock") || strings.HasPrefix(p, "/root") || strings.HasPrefix(p, "/proc")
}
