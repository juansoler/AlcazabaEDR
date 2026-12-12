package fleet

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type actionJobRef struct {
	JobID  string
	HostID string
}

// Manager persists and coordinates host groups, software catalog, deployment jobs,
// cached inventories, software compliance policies, and endpoint resource history.
type Manager struct {
	mu              sync.RWMutex
	baseDir         string
	packagesDir     string
	groups          map[string]*HostGroup
	packages        map[string]*SoftwarePackage
	jobs            map[string]*DeploymentJob
	inventories     map[string]*CachedInventory
	policies        map[string]*SoftwarePolicy
	resourceHistory map[string][]ResourceSample
	actionToJob     map[string]actionJobRef
}

// NewManager creates or loads a fleet manager backed by <dataDir>/fleet.
func NewManager(dataDir string) *Manager {
	baseDir := filepath.Join(dataDir, "fleet")
	packagesDir := filepath.Join(baseDir, "packages")
	_ = os.MkdirAll(packagesDir, 0o755)

	m := &Manager{
		baseDir:         baseDir,
		packagesDir:     packagesDir,
		groups:          make(map[string]*HostGroup),
		packages:        make(map[string]*SoftwarePackage),
		jobs:            make(map[string]*DeploymentJob),
		inventories:     make(map[string]*CachedInventory),
		policies:        make(map[string]*SoftwarePolicy),
		resourceHistory: make(map[string][]ResourceSample),
		actionToJob:     make(map[string]actionJobRef),
	}
	m.loadAll()
	return m
}

func (m *Manager) loadAll() {
	var groups []*HostGroup
	if readJSONFile(filepath.Join(m.baseDir, "groups.json"), &groups) {
		for _, g := range groups {
			if g != nil && g.ID != "" {
				m.groups[g.ID] = g
			}
		}
	}

	var pkgs []*SoftwarePackage
	if readJSONFile(filepath.Join(m.baseDir, "packages.json"), &pkgs) {
		for _, p := range pkgs {
			if p != nil && p.ID != "" {
				m.packages[p.ID] = p
			}
		}
	}

	var jobs []*DeploymentJob
	if readJSONFile(filepath.Join(m.baseDir, "jobs.json"), &jobs) {
		for _, j := range jobs {
			if j != nil && j.ID != "" {
				m.jobs[j.ID] = j
				for hostID, t := range j.Targets {
					if t != nil && t.ActionID != "" && (t.Status == "dispatched" || t.Status == "queued") {
						m.actionToJob[t.ActionID] = actionJobRef{JobID: j.ID, HostID: hostID}
					}
				}
			}
		}
	}

	var invs []*CachedInventory
	if readJSONFile(filepath.Join(m.baseDir, "inventories.json"), &invs) {
		for _, inv := range invs {
			if inv != nil && inv.HostID != "" {
				m.inventories[inv.HostID] = inv
			}
		}
	}

	var pols []*SoftwarePolicy
	if readJSONFile(filepath.Join(m.baseDir, "policies.json"), &pols) {
		for _, p := range pols {
			if p != nil && p.ID != "" {
				m.policies[p.ID] = p
			}
		}
	}
}

func readJSONFile(path string, dst interface{}) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(data, dst) == nil
}

// idSeq makes generated IDs unique even when the platform clock granularity
// is coarse: on Windows two UnixNano calls microseconds apart can return the
// same value, which would make two entities created back to back collide on
// the same ID and silently overwrite each other.
var idSeq atomic.Uint64

// newID returns a collision-proof ID with the given prefix.
func newID(prefix string) string {
	return fmt.Sprintf("%s_%d_%d", prefix, time.Now().UnixNano(), idSeq.Add(1))
}

func writeJSONFile(path string, v interface{}) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
