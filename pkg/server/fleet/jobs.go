package fleet

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// JobTarget tracks the execution status of a deployment job on one host.
type JobTarget struct {
	HostID     string `json:"host_id"`
	ActionID   string `json:"action_id,omitempty"`
	Status     string `json:"status"` // "queued", "dispatched", "completed", "failed"
	Message    string `json:"message,omitempty"`
	Output     string `json:"output,omitempty"`
	UpdatedAt  int64  `json:"updated_at"`
	FinishedAt int64  `json:"finished_at,omitempty"`
}

// DeploymentJob represents a software install/update/uninstall rollout across hosts/groups.
type DeploymentJob struct {
	ID          string                `json:"id"`
	Operation   string                `json:"operation"` // "install", "update", "uninstall"
	PackageID   string                `json:"package_id,omitempty"`
	PackageName string                `json:"package_name"`
	Provider    string                `json:"provider"`
	Version     string                `json:"version,omitempty"`
	DownloadURL string                `json:"download_url,omitempty"`
	SHA256      string                `json:"sha256,omitempty"`
	FileName    string                `json:"file_name,omitempty"`
	SilentArgs  string                `json:"silent_args,omitempty"`
	GroupIDs    []string              `json:"group_ids,omitempty"`
	HostIDs     []string              `json:"host_ids"`
	Status      string                `json:"status"` // "pending", "running", "completed", "partial", "failed"
	Targets     map[string]*JobTarget `json:"targets"`
	CreatedAt   int64                 `json:"created_at"`
	UpdatedAt   int64                 `json:"updated_at"`
	CreatedBy   string                `json:"created_by,omitempty"`
}

func cloneJob(j *DeploymentJob) DeploymentJob {
	cp := *j
	cp.GroupIDs = append([]string(nil), j.GroupIDs...)
	cp.HostIDs = append([]string(nil), j.HostIDs...)
	cp.Targets = make(map[string]*JobTarget, len(j.Targets))
	for k, v := range j.Targets {
		if v != nil {
			tv := *v
			cp.Targets[k] = &tv
		}
	}
	return cp
}

func recomputeJobStatus(j *DeploymentJob) {
	var queued, dispatched, completed, failed int
	for _, t := range j.Targets {
		if t == nil {
			continue
		}
		switch t.Status {
		case "queued":
			queued++
		case "dispatched":
			dispatched++
		case "completed":
			completed++
		case "failed":
			failed++
		}
	}
	total := len(j.Targets)
	switch {
	case total == 0:
		j.Status = "completed"
	case dispatched > 0 || (queued > 0 && (completed > 0 || failed > 0)):
		j.Status = "running"
	case queued == total:
		j.Status = "pending"
	case completed == total:
		j.Status = "completed"
	case failed == total:
		j.Status = "failed"
	default:
		j.Status = "partial"
	}
}

func (m *Manager) saveJobsLocked() error {
	list := make([]*DeploymentJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		list = append(list, j)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt > list[j].CreatedAt
	})
	if len(list) > 200 {
		list = list[:200]
	}
	return writeJSONFile(filepath.Join(m.baseDir, "jobs.json"), list)
}

// CreateJob creates and persists a new DeploymentJob with all targets initially queued.
func (m *Manager) CreateJob(job DeploymentJob) (DeploymentJob, error) {
	job.Operation = strings.ToLower(strings.TrimSpace(job.Operation))
	switch job.Operation {
	case "install", "update", "uninstall":
	default:
		return DeploymentJob{}, fmt.Errorf("unsupported operation %q", job.Operation)
	}
	hosts := dedupStrings(job.HostIDs)
	if len(hosts) == 0 {
		return DeploymentJob{}, fmt.Errorf("at least one target host is required")
	}

	now := time.Now().Unix()
	if job.ID == "" {
		job.ID = fmt.Sprintf("job_%d", time.Now().UnixNano())
	}
	job.HostIDs = hosts
	job.GroupIDs = dedupStrings(job.GroupIDs)
	job.CreatedAt = now
	job.UpdatedAt = now
	job.Targets = make(map[string]*JobTarget, len(hosts))
	for _, h := range hosts {
		job.Targets[h] = &JobTarget{
			HostID:    h,
			Status:    "queued",
			UpdatedAt: now,
		}
	}
	recomputeJobStatus(&job)

	m.mu.Lock()
	defer m.mu.Unlock()
	cp := cloneJob(&job)
	m.jobs[job.ID] = &cp
	if err := m.saveJobsLocked(); err != nil {
		return DeploymentJob{}, err
	}
	return cloneJob(&cp), nil
}

func (m *Manager) ListJobs() []DeploymentJob {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]DeploymentJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		out = append(out, cloneJob(j))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

func (m *Manager) GetJob(id string) (DeploymentJob, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	if !ok {
		return DeploymentJob{}, false
	}
	return cloneJob(j), true
}

// MarkTargetDispatched records the gRPC action ID for a job target when sent to an online agent.
func (m *Manager) MarkTargetDispatched(jobID, hostID, actionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[jobID]
	if !ok {
		return fmt.Errorf("job %q not found", jobID)
	}
	t, ok := j.Targets[hostID]
	if !ok {
		return fmt.Errorf("host %q not in job %q", hostID, jobID)
	}
	now := time.Now().Unix()
	t.ActionID = actionID
	t.Status = "dispatched"
	t.Message = "Enviado al agente"
	t.UpdatedAt = now
	j.UpdatedAt = now
	m.actionToJob[actionID] = actionJobRef{JobID: jobID, HostID: hostID}
	recomputeJobStatus(j)
	return m.saveJobsLocked()
}

// RecordActionResult updates a job target when the agent reports an ActionResult.
func (m *Manager) RecordActionResult(actionID string, success bool, message string) (DeploymentJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ref, ok := m.actionToJob[actionID]
	if !ok {
		return DeploymentJob{}, false
	}
	delete(m.actionToJob, actionID)
	j, ok := m.jobs[ref.JobID]
	if !ok {
		return DeploymentJob{}, false
	}
	t, ok := j.Targets[ref.HostID]
	if !ok {
		return DeploymentJob{}, false
	}
	now := time.Now().Unix()
	if success {
		t.Status = "completed"
	} else {
		t.Status = "failed"
	}
	t.Message = message
	t.Output = message
	t.UpdatedAt = now
	t.FinishedAt = now
	j.UpdatedAt = now
	recomputeJobStatus(j)
	_ = m.saveJobsLocked()
	return cloneJob(j), true
}

// PendingTargetsForHost returns all jobs that have a queued target for hostID.
func (m *Manager) PendingTargetsForHost(hostID string) []DeploymentJob {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []DeploymentJob
	for _, j := range m.jobs {
		if t, ok := j.Targets[hostID]; ok && t != nil && t.Status == "queued" {
			out = append(out, cloneJob(j))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out
}

// ResetFailedTargets sets failed (or stuck dispatched) targets back to queued for retry.
func (m *Manager) ResetFailedTargets(jobID string) (DeploymentJob, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[jobID]
	if !ok {
		return DeploymentJob{}, nil, fmt.Errorf("job %q not found", jobID)
	}
	now := time.Now().Unix()
	var hostIDs []string
	for hostID, t := range j.Targets {
		if t == nil {
			continue
		}
		if t.Status == "failed" || t.Status == "queued" {
			t.Status = "queued"
			t.ActionID = ""
			t.Message = "Reintento encolado"
			t.UpdatedAt = now
			hostIDs = append(hostIDs, hostID)
		}
	}
	j.UpdatedAt = now
	recomputeJobStatus(j)
	if err := m.saveJobsLocked(); err != nil {
		return DeploymentJob{}, nil, err
	}
	return cloneJob(j), hostIDs, nil
}
