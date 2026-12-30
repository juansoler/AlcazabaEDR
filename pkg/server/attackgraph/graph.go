package attackgraph

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
)

// NodeKind classifies entities in the Attack Path Graph.
type NodeKind string

const (
	NodeInternet      NodeKind = "internet"
	NodeAsset         NodeKind = "asset"
	NodeService       NodeKind = "service"
	NodeVulnerability NodeKind = "vulnerability"
	NodeIdentity      NodeKind = "identity"
	NodeSecret        NodeKind = "secret"
	NodeCrownJewel    NodeKind = "crown_jewel"
)

// Node represents a vertex in the Attack Path Graph.
type Node struct {
	ID           string                 `json:"id"`
	Kind         NodeKind               `json:"kind"`
	Label        string                 `json:"label"`
	HostID       string                 `json:"host_id,omitempty"`
	RiskScore    float64                `json:"risk_score,omitempty"`
	IsEntryPoint bool                   `json:"is_entry_point,omitempty"`
	IsCrownJewel bool                   `json:"is_crown_jewel,omitempty"`
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
}

// Edge represents a directed trust/exploit/access transition.
// Lower Cost means an easier transition for an attacker.
type Edge struct {
	From      string  `json:"from"`
	To        string  `json:"to"`
	Relation  string  `json:"relation"`
	Cost      float64 `json:"cost"`
	Evidence  string  `json:"evidence,omitempty"`
	BlockedBy string  `json:"blocked_by,omitempty"`
}

// AttackPath is an explainable chain from an entry point to a crown jewel.
type AttackPath struct {
	ID          string   `json:"id"`
	EntryID     string   `json:"entry_id"`
	TargetID    string   `json:"target_id"`
	NodeIDs     []string `json:"node_ids"`
	Relations   []string `json:"relations"`
	TotalCost   float64  `json:"total_cost"`
	RiskScore   float64  `json:"risk_score"` // 0..100
	Chokepoint  string   `json:"chokepoint,omitempty"`
	Explanation string   `json:"explanation"`
}

// Chokepoint ranks nodes that appear across the most high-risk attack paths.
type Chokepoint struct {
	NodeID     string  `json:"node_id"`
	Label      string  `json:"label"`
	Kind       string  `json:"kind"`
	PathCount  int     `json:"path_count"`
	RiskWeight float64 `json:"risk_weight"`
}

// SimulationResult describes the counterfactual impact of mitigating one node/edge.
type SimulationResult struct {
	MitigatedNodeID string  `json:"mitigated_node_id"`
	PathsBefore     int     `json:"paths_before"`
	PathsAfter      int     `json:"paths_after"`
	PathsBroken     int     `json:"paths_broken"`
	RiskBefore      float64 `json:"risk_before"`
	RiskAfter       float64 `json:"risk_after"`
	RiskReduction   float64 `json:"risk_reduction"`
}

// Graph is a thread-safe in-memory Attack Path Graph supporting Dijkstra
// shortest paths, chokepoint centrality ranking, and counterfactual simulation.
type Graph struct {
	mu    sync.RWMutex
	nodes map[string]Node
	adj   map[string][]Edge
}

// NewGraph creates an empty Attack Path Graph.
func NewGraph() *Graph {
	return &Graph{
		nodes: make(map[string]Node),
		adj:   make(map[string][]Edge),
	}
}

func (g *Graph) UpsertNode(n Node) {
	if n.ID == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nodes[n.ID] = n
}

func (g *Graph) AddEdge(e Edge) {
	if e.From == "" || e.To == "" {
		return
	}
	if e.Cost <= 0 {
		e.Cost = 1.0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := range g.adj[e.From] {
		if g.adj[e.From][i].To == e.To && g.adj[e.From][i].Relation == e.Relation {
			g.adj[e.From][i] = e
			return
		}
	}
	g.adj[e.From] = append(g.adj[e.From], e)
}

func (g *Graph) Snapshot() ([]Node, []Edge) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	nodes := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		nodes = append(nodes, n)
	}
	var edges []Edge
	for _, list := range g.adj {
		edges = append(edges, list...)
	}
	return nodes, edges
}

// ComputePaths finds lowest-cost attack paths from every entry point to every
// crown jewel using Dijkstra's algorithm, ignoring any node in disabledNodes.
func (g *Graph) ComputePaths(disabledNodes map[string]bool) []AttackPath {
	g.mu.RLock()
	defer g.mu.RUnlock()

	var entries, targets []string
	for id, n := range g.nodes {
		if disabledNodes[id] {
			continue
		}
		if n.IsEntryPoint {
			entries = append(entries, id)
		}
		if n.IsCrownJewel {
			targets = append(targets, id)
		}
	}
	sort.Strings(entries)
	sort.Strings(targets)

	var paths []AttackPath
	for _, src := range entries {
		for _, dst := range targets {
			if src == dst {
				continue
			}
			if p, ok := g.dijkstraLocked(src, dst, disabledNodes); ok {
				paths = append(paths, p)
			}
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		return paths[i].RiskScore > paths[j].RiskScore
	})
	return paths
}

// RankChokepoints returns intermediate nodes ranked by how many open attack
// paths they carry, helping defenders break the most paths with one fix.
func (g *Graph) RankChokepoints(paths []AttackPath) []Chokepoint {
	g.mu.RLock()
	defer g.mu.RUnlock()

	counts := make(map[string]int)
	weights := make(map[string]float64)
	for _, p := range paths {
		for i := 1; i < len(p.NodeIDs)-1; i++ {
			id := p.NodeIDs[i]
			counts[id]++
			weights[id] += p.RiskScore
		}
	}
	out := make([]Chokepoint, 0, len(counts))
	for id, cnt := range counts {
		n := g.nodes[id]
		out = append(out, Chokepoint{
			NodeID:     id,
			Label:      n.Label,
			Kind:       string(n.Kind),
			PathCount:  cnt,
			RiskWeight: math.Round(weights[id]*100) / 100,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PathCount != out[j].PathCount {
			return out[i].PathCount > out[j].PathCount
		}
		return out[i].RiskWeight > out[j].RiskWeight
	})
	return out
}

// SimulateMitigation calculates how many attack paths and how much risk are
// removed if nodeID is patched, isolated, or blocked.
func (g *Graph) SimulateMitigation(nodeID string) SimulationResult {
	before := g.ComputePaths(nil)
	after := g.ComputePaths(map[string]bool{nodeID: true})

	sumRisk := func(ps []AttackPath) float64 {
		var total float64
		for _, p := range ps {
			total += p.RiskScore
		}
		return math.Round(total*100) / 100
	}
	rb := sumRisk(before)
	ra := sumRisk(after)
	return SimulationResult{
		MitigatedNodeID: nodeID,
		PathsBefore:     len(before),
		PathsAfter:      len(after),
		PathsBroken:     len(before) - len(after),
		RiskBefore:      rb,
		RiskAfter:       ra,
		RiskReduction:   math.Round((rb-ra)*100) / 100,
	}
}

func (g *Graph) dijkstraLocked(src, dst string, disabled map[string]bool) (AttackPath, bool) {
	dist := map[string]float64{src: 0}
	prev := map[string]string{}
	prevRel := map[string]string{}

	pq := &pqItemHeap{{id: src, dist: 0}}
	heap.Init(pq)

	for pq.Len() > 0 {
		cur := heap.Pop(pq).(pqItem)
		if cur.id == dst {
			break
		}
		if cur.dist > dist[cur.id] {
			continue
		}
		for _, e := range g.adj[cur.id] {
			if disabled[e.To] || e.BlockedBy != "" {
				continue
			}
			nd := cur.dist + e.Cost
			if old, ok := dist[e.To]; !ok || nd < old {
				dist[e.To] = nd
				prev[e.To] = cur.id
				prevRel[e.To] = e.Relation
				heap.Push(pq, pqItem{id: e.To, dist: nd})
			}
		}
	}

	totalCost, reached := dist[dst]
	if !reached {
		return AttackPath{}, false
	}

	var revNodes, revRels []string
	for cur := dst; cur != ""; cur = prev[cur] {
		revNodes = append(revNodes, cur)
		if rel := prevRel[cur]; rel != "" {
			revRels = append(revRels, rel)
		}
	}
	nodeIDs := make([]string, len(revNodes))
	for i := range revNodes {
		nodeIDs[i] = revNodes[len(revNodes)-1-i]
	}
	rels := make([]string, len(revRels))
	for i := range revRels {
		rels[i] = revRels[len(revRels)-1-i]
	}

	// Higher cost => lower risk; short low-cost paths approach 100.
	risk := math.Round(math.Max(5, math.Min(100, 100.0/(1.0+totalCost*0.18)))*100) / 100
	var parts []string
	for i, id := range nodeIDs {
		label := g.nodes[id].Label
		if label == "" {
			label = id
		}
		parts = append(parts, label)
		if i < len(rels) {
			parts = append(parts, "--["+rels[i]+"]-->")
		}
	}
	chokepoint := ""
	if len(nodeIDs) > 2 {
		chokepoint = nodeIDs[len(nodeIDs)/2]
	}
	h := sha256.Sum256([]byte(strings.Join(nodeIDs, "->")))
	return AttackPath{
		ID:          "ap_" + hex.EncodeToString(h[:8]),
		EntryID:     src,
		TargetID:    dst,
		NodeIDs:     nodeIDs,
		Relations:   rels,
		TotalCost:   math.Round(totalCost*100) / 100,
		RiskScore:   risk,
		Chokepoint:  chokepoint,
		Explanation: fmt.Sprintf("%s", strings.Join(parts, " ")),
	}, true
}

type pqItem struct {
	id   string
	dist float64
}

type pqItemHeap []pqItem

func (h pqItemHeap) Len() int           { return len(h) }
func (h pqItemHeap) Less(i, j int) bool { return h[i].dist < h[j].dist }
func (h pqItemHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *pqItemHeap) Push(x interface{}) {
	*h = append(*h, x.(pqItem))
}
func (h *pqItemHeap) Pop() interface{} {
	old := *h
	n := len(old)
	it := old[n-1]
	*h = old[:n-1]
	return it
}
