package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	maxTrackedHosts        = 256
	maxTrackedProcsPerHost = 2048
	processTreeNodeTTL     = 30 * time.Minute
)

// ProcessNode stores observed telemetry for one live or recently seen PID on a host.
// No field is guessed: only facts reported in prior events on the same host are kept.
type ProcessNode struct {
	PID         int
	PPID        int
	Name        string
	Path        string
	CommandLine string
	User        string
	Hash        string
	ParentName  string
	ParentPath  string
	TreeID      string
	FirstSeen   time.Time
	LastSeen    time.Time
}

type hostProcessTree struct {
	nodes    map[int]*ProcessNode
	lastSeen time.Time
}

// ProcessTreeTracker maintains a bounded per-host PPID->PID execution tree so
// events from child processes, network sockets, and file activity inherit
// real lineage context and share a deterministic tree correlation ID.
type ProcessTreeTracker struct {
	mu    sync.Mutex
	hosts map[string]*hostProcessTree
}

func NewProcessTreeTracker() *ProcessTreeTracker {
	return &ProcessTreeTracker{
		hosts: make(map[string]*hostProcessTree),
	}
}

// Observe updates the host's process tree from event and enriches event.EnrichedData
// with observed lineage facts ("tree_id", "parent_command_line", "lineage_chain")
// without mutating raw ProcessInfo fields that were absent on the wire.
func (t *ProcessTreeTracker) Observe(event *NormalizedEvent) string {
	if event == nil || event.HostID == "" {
		return ""
	}
	ts := event.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ht := t.ensureHostLocked(event.HostID, ts)

	switch {
	case event.Process != nil && event.Process.PID > 0:
		p := event.Process
		var parentNode *ProcessNode
		if p.PPID > 0 {
			parentNode = ht.nodes[p.PPID]
		}

		treeID := ""
		if parentNode != nil && !isRootDispatcher(parentNode.Name) {
			treeID = parentNode.TreeID
		}
		if treeID == "" {
			if existing, ok := ht.nodes[p.PID]; ok && existing.Name == p.Name && existing.TreeID != "" {
				treeID = existing.TreeID
			} else {
				seed := fmt.Sprintf("%s|pid:%d|ppid:%d|%s|%d", event.HostID, p.PID, p.PPID, p.Name, ts.Unix())
				sum := sha256.Sum256([]byte(seed))
				treeID = hex.EncodeToString(sum[:])[:16]
			}
		}

		node := &ProcessNode{
			PID:         p.PID,
			PPID:        p.PPID,
			Name:        p.Name,
			Path:        p.Path,
			CommandLine: p.CommandLine,
			User:        p.User,
			Hash:        p.Hash,
			ParentName:  p.ParentName,
			ParentPath:  p.ParentPath,
			TreeID:      treeID,
			FirstSeen:   ts,
			LastSeen:    ts,
		}
		ht.nodes[p.PID] = node
		t.pruneHostProcsLocked(ht, ts)

		if event.EnrichedData == nil {
			event.EnrichedData = make(map[string]interface{})
		}
		event.EnrichedData["tree_id"] = treeID
		if parentNode != nil && parentNode.CommandLine != "" {
			event.EnrichedData["parent_command_line"] = parentNode.CommandLine
		}
		if chain := t.buildLineageChainLocked(ht, p.PID); len(chain) > 1 {
			event.EnrichedData["lineage_chain"] = strings.Join(chain, " -> ")
		}
		return treeID

	case event.Network != nil && event.Network.PID > 0:
		if node, ok := ht.nodes[event.Network.PID]; ok {
			node.LastSeen = ts
			if event.EnrichedData == nil {
				event.EnrichedData = make(map[string]interface{})
			}
			event.EnrichedData["tree_id"] = node.TreeID
			if node.Path != "" {
				event.EnrichedData["process_path"] = node.Path
			}
			if node.CommandLine != "" {
				event.EnrichedData["command_line"] = node.CommandLine
			}
			if node.User != "" {
				event.EnrichedData["user"] = node.User
			}
			if node.Hash != "" {
				event.EnrichedData["sha256"] = node.Hash
			}
			if node.PPID > 0 {
				event.EnrichedData["parent_pid"] = node.PPID
			}
			var parentNode *ProcessNode
			if node.PPID > 0 {
				parentNode = ht.nodes[node.PPID]
			}
			parentName := node.ParentName
			if parentNode != nil && parentNode.Name != "" {
				parentName = parentNode.Name
			}
			if parentName != "" {
				event.EnrichedData["parent_name"] = parentName
			}
			parentPath := node.ParentPath
			if parentNode != nil && parentNode.Path != "" {
				parentPath = parentNode.Path
			}
			if parentPath != "" {
				event.EnrichedData["parent_path"] = parentPath
			}
			if chain := t.buildLineageChainLocked(ht, node.PID); len(chain) > 1 {
				event.EnrichedData["lineage_chain"] = strings.Join(chain, " -> ")
			}
			return node.TreeID
		}

	case event.Hash != nil && event.Hash.PID > 0:
		if node, ok := ht.nodes[event.Hash.PID]; ok {
			node.LastSeen = ts
			if event.EnrichedData == nil {
				event.EnrichedData = make(map[string]interface{})
			}
			event.EnrichedData["tree_id"] = node.TreeID
			return node.TreeID
		}
	}

	return ""
}

func (t *ProcessTreeTracker) ensureHostLocked(hostID string, now time.Time) *hostProcessTree {
	if len(t.hosts) >= maxTrackedHosts {
		for h, tree := range t.hosts {
			if now.Sub(tree.lastSeen) > processTreeNodeTTL {
				delete(t.hosts, h)
			}
		}
		if len(t.hosts) >= maxTrackedHosts {
			var oldestHost string
			var oldestTime time.Time
			for h, tree := range t.hosts {
				if oldestHost == "" || tree.lastSeen.Before(oldestTime) {
					oldestHost = h
					oldestTime = tree.lastSeen
				}
			}
			if oldestHost != "" {
				delete(t.hosts, oldestHost)
			}
		}
	}
	ht, ok := t.hosts[hostID]
	if !ok {
		ht = &hostProcessTree{
			nodes: make(map[int]*ProcessNode),
		}
		t.hosts[hostID] = ht
	}
	ht.lastSeen = now
	return ht
}

func (t *ProcessTreeTracker) pruneHostProcsLocked(ht *hostProcessTree, now time.Time) {
	if len(ht.nodes) <= maxTrackedProcsPerHost {
		return
	}
	for pid, n := range ht.nodes {
		if now.Sub(n.LastSeen) > processTreeNodeTTL {
			delete(ht.nodes, pid)
		}
	}
	if len(ht.nodes) > maxTrackedProcsPerHost {
		var oldestPID int
		var oldestTS time.Time
		for pid, n := range ht.nodes {
			if oldestPID == 0 || n.LastSeen.Before(oldestTS) {
				oldestPID = pid
				oldestTS = n.LastSeen
			}
		}
		if oldestPID != 0 {
			delete(ht.nodes, oldestPID)
		}
	}
}

func (t *ProcessTreeTracker) buildLineageChainLocked(ht *hostProcessTree, pid int) []string {
	var rev []string
	visited := make(map[int]bool, 8)
	curr := pid
	for depth := 0; depth < 6 && curr > 0 && !visited[curr]; depth++ {
		visited[curr] = true
		node, ok := ht.nodes[curr]
		if !ok {
			break
		}
		label := baseName(node.Name)
		if label == "" {
			label = fmt.Sprintf("pid:%d", node.PID)
		}
		rev = append(rev, fmt.Sprintf("%s(%d)", label, node.PID))
		if depth == 0 && node.PPID > 0 {
			if _, hasParent := ht.nodes[node.PPID]; !hasParent && eventParentLabel(node) != "" {
				rev = append(rev, fmt.Sprintf("%s(%d)", eventParentLabel(node), node.PPID))
				break
			}
		}
		curr = node.PPID
	}
	out := make([]string, len(rev))
	for i := range rev {
		out[len(rev)-1-i] = rev[i]
	}
	return out
}

func eventParentLabel(n *ProcessNode) string {
	if n == nil {
		return ""
	}
	if label := baseName(strings.TrimSpace(n.ParentName)); label != "" {
		return label
	}
	return baseName(strings.TrimSpace(n.ParentPath))
}

// isRootDispatcher reports OS top-level session/service dispatchers whose
// children should NOT all collapse into one giant incident across an endpoint.
func isRootDispatcher(name string) bool {
	switch strings.ToLower(baseName(strings.TrimSpace(name))) {
	case "explorer.exe", "services.exe", "svchost.exe", "wininit.exe", "winlogon.exe",
		"userinit.exe", "systemd", "init", "launchd":
		return true
	default:
		return false
	}
}
