package storyline

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/storage"
)

// Builder correlates endpoint alerts and multi-domain XDR signals into unified Storylines.
type Builder struct {
	Window time.Duration
}

// NewBuilder constructs a Storyline Builder with a default 15-minute correlation window.
func NewBuilder() *Builder {
	return &Builder{Window: 15 * time.Minute}
}

type item struct {
	id          string
	domain      string
	hostID      string
	user        string
	remoteIP    string
	processName string
	parentName  string
	sha256      string
	title       string
	severity    string
	mitre       []string
	timestamp   time.Time
	isAlert     bool
}

// BuildFromAlerts groups related alerts and external signals into unified Storylines.
func (b *Builder) BuildFromAlerts(alerts []storage.AlertRecord, extra []ExternalSignal) []Storyline {
	window := b.Window
	if window <= 0 {
		window = 15 * time.Minute
	}

	var items []item
	for _, a := range alerts {
		it := item{
			id:        a.AlertID,
			domain:    classifyDomain(a.Source, a.DetectionType),
			hostID:    strings.TrimSpace(a.HostID),
			title:     a.Title,
			severity:  strings.ToLower(strings.TrimSpace(a.Severity)),
			timestamp: a.Timestamp,
			isAlert:   true,
		}
		if a.EventData != nil {
			it.processName = strField(a.EventData, "name", "process_name")
			it.parentName = strField(a.EventData, "parent_name")
			it.user = strField(a.EventData, "user", "username")
			it.remoteIP = strField(a.EventData, "remote_address", "remote_ip")
			it.sha256 = strField(a.EventData, "sha256", "hash")
		}
		it.mitre = detection.ExtractMitreTechniques([]string{a.RuleID, a.MetadataJSON})
		items = append(items, it)
	}
	for _, s := range extra {
		dom := s.Domain
		if dom == "" {
			dom = "xdr"
		}
		items = append(items, item{
			id:          s.ID,
			domain:      dom,
			hostID:      strings.TrimSpace(s.HostID),
			user:        strings.TrimSpace(s.User),
			remoteIP:    strings.TrimSpace(s.RemoteIP),
			processName: strings.TrimSpace(s.ProcessName),
			sha256:      strings.TrimSpace(s.SHA256),
			title:       s.Title,
			severity:    strings.ToLower(strings.TrimSpace(s.Severity)),
			mitre:       s.MITRE,
			timestamp:   s.Timestamp,
		})
	}

	if len(items) == 0 {
		return nil
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].timestamp.Before(items[j].timestamp)
	})

	// Union-Find clustering across shared host, user, SHA256, or remote IP within the window.
	parent := make([]int, len(items))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		if parent[x] != x {
			parent[x] = find(parent[x])
		}
		return parent[x]
	}
	union := func(a, c int) {
		ra, rc := find(a), find(c)
		if ra != rc {
			parent[rc] = ra
		}
	}

	for i := 0; i < len(items); i++ {
		for j := i + 1; j < len(items); j++ {
			if items[j].timestamp.Sub(items[i].timestamp) > window {
				break
			}
			if sharesEntity(items[i], items[j]) {
				union(i, j)
			}
		}
	}

	clusters := make(map[int][]item)
	for i, it := range items {
		r := find(i)
		clusters[r] = append(clusters[r], it)
	}

	var out []Storyline
	for _, grp := range clusters {
		out = append(out, buildStoryline(grp))
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

func sharesEntity(a, b item) bool {
	if a.hostID != "" && strings.EqualFold(a.hostID, b.hostID) {
		return true
	}
	if a.sha256 != "" && strings.EqualFold(a.sha256, b.sha256) {
		return true
	}
	if a.remoteIP != "" && strings.EqualFold(a.remoteIP, b.remoteIP) {
		return true
	}
	if a.user != "" && strings.EqualFold(a.user, b.user) {
		return true
	}
	return false
}

func buildStoryline(grp []item) Storyline {
	first := grp[0]
	last := grp[len(grp)-1]

	nodeMap := map[string]Node{}
	edgeMap := map[string]Edge{}
	hosts := map[string]bool{}
	users := map[string]bool{}
	procs := map[string]bool{}
	ips := map[string]bool{}
	domains := map[string]bool{}
	mitres := map[string]bool{}
	stages := map[string]bool{}
	alertIDs := make([]string, 0, len(grp))
	maxSev := "low"
	maxSevRank := 0

	addNode := func(id, kind, label string) {
		if id == "" || label == "" {
			return
		}
		if _, ok := nodeMap[id]; !ok {
			nodeMap[id] = Node{ID: id, Kind: kind, Label: label}
		}
	}
	addEdge := func(from, to, label string) {
		if from == "" || to == "" || from == to {
			return
		}
		k := from + "|" + to + "|" + label
		if _, ok := edgeMap[k]; !ok {
			edgeMap[k] = Edge{From: from, To: to, Label: label}
		}
	}

	for _, it := range grp {
		if it.isAlert {
			alertIDs = append(alertIDs, it.id)
		}
		if r := sevRank(it.severity); r > maxSevRank {
			maxSevRank = r
			maxSev = it.severity
		}
		domains[it.domain] = true
		for _, m := range it.mitre {
			mitres[m] = true
			if st := mitreToStage(m); st != "" {
				stages[st] = true
			}
		}
		if st := inferStageFromTitle(it.title); st != "" {
			stages[st] = true
		}

		hostNode := ""
		if it.hostID != "" {
			hosts[it.hostID] = true
			hostNode = "host:" + it.hostID
			addNode(hostNode, "host", it.hostID)
		}
		procNode := ""
		if it.processName != "" {
			procs[it.processName] = true
			procNode = "proc:" + strings.ToLower(it.processName)
			addNode(procNode, "process", it.processName)
			addEdge(hostNode, procNode, "executed")
		}
		if it.parentName != "" && procNode != "" {
			parentNode := "proc:" + strings.ToLower(it.parentName)
			addNode(parentNode, "process", it.parentName)
			addEdge(parentNode, procNode, "spawned")
		}
		if it.user != "" {
			users[it.user] = true
			userNode := "user:" + strings.ToLower(it.user)
			addNode(userNode, "user", it.user)
			if procNode != "" {
				addEdge(userNode, procNode, "ran")
			} else {
				addEdge(userNode, hostNode, "accessed")
			}
		}
		if it.remoteIP != "" {
			ips[it.remoteIP] = true
			ipNode := "ip:" + it.remoteIP
			addNode(ipNode, "ip", it.remoteIP)
			if procNode != "" {
				addEdge(procNode, ipNode, "connected_to")
			} else {
				addEdge(hostNode, ipNode, "communicated_with")
			}
		}
	}

	nodes := make([]Node, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, n)
	}
	edges := make([]Edge, 0, len(edgeMap))
	for _, e := range edgeMap {
		edges = append(edges, e)
	}

	domainList := sortedKeys(domains)
	mitreList := sortedKeys(mitres)
	stageList := sortedKeys(stages)

	risk := maxSevRank*18 + len(domainList)*10 + len(stageList)*6 + min(len(grp)*3, 18)
	if risk > 100 {
		risk = 100
	}

	hash := sha256.Sum256([]byte(first.id + "|" + last.id + "|" + first.hostID))
	sid := "stl_" + hex.EncodeToString(hash[:6])

	rootCause := first.title
	if first.processName != "" {
		rootCause = fmt.Sprintf("%s (%s)", first.title, first.processName)
	}

	title := fmt.Sprintf("Incident Storyline: %s", first.title)
	if len(grp) > 1 {
		title = fmt.Sprintf("%s (+%d correlated signals)", first.title, len(grp)-1)
	}

	narrative := fmt.Sprintf(
		"Unified %d signal(s) across %s impacting %d host(s), %d user(s), %d process(es), and %d remote IP(s). Initial trigger: %s. Kill-chain stages: %s.",
		len(grp),
		strings.Join(domainList, ", "),
		len(hosts), len(users), len(procs), len(ips),
		rootCause,
		defaultIfEmpty(strings.Join(stageList, " -> "), "detection"),
	)

	return Storyline{
		StorylineID:     sid,
		Title:           title,
		Severity:        maxSev,
		RiskScore:       risk,
		RootCause:       rootCause,
		Domains:         domainList,
		KillChainStages: stageList,
		MitreTechniques: mitreList,
		BlastRadius: BlastRadius{
			Hosts:     len(hosts),
			Users:     len(users),
			Processes: len(procs),
			RemoteIPs: len(ips),
		},
		Nodes:     nodes,
		Edges:     edges,
		AlertIDs:  alertIDs,
		FirstSeen: first.timestamp,
		LastSeen:  last.timestamp,
		Narrative: narrative,
	}
}

func classifyDomain(source, detType string) string {
	s := strings.ToLower(source + " " + detType)
	switch {
	case strings.Contains(s, "wazuh"):
		return "wazuh"
	case strings.Contains(s, "identity") || strings.Contains(s, "itdr"):
		return "identity"
	case strings.Contains(s, "cloud") || strings.Contains(s, "k8s"):
		return "cloud"
	case strings.Contains(s, "suricata") || strings.Contains(s, "zeek") || strings.Contains(s, "network") || strings.Contains(s, "url"):
		return "network"
	default:
		return "endpoint"
	}
}

func mitreToStage(t string) string {
	switch {
	case strings.HasPrefix(t, "T1566"):
		return "initial_access"
	case strings.HasPrefix(t, "T1059"), strings.HasPrefix(t, "T1204"):
		return "execution"
	case strings.HasPrefix(t, "T1547"), strings.HasPrefix(t, "T1053"):
		return "persistence"
	case strings.HasPrefix(t, "T1562"), strings.HasPrefix(t, "T1027"):
		return "defense_evasion"
	case strings.HasPrefix(t, "T1003"), strings.HasPrefix(t, "T1558"):
		return "credential_access"
	case strings.HasPrefix(t, "T1021"):
		return "lateral_movement"
	case strings.HasPrefix(t, "T1071"):
		return "command_and_control"
	case strings.HasPrefix(t, "T1486"), strings.HasPrefix(t, "T1490"):
		return "impact"
	default:
		return ""
	}
}

func inferStageFromTitle(title string) string {
	l := strings.ToLower(title)
	switch {
	case strings.Contains(l, "phish"):
		return "initial_access"
	case strings.Contains(l, "powershell") || strings.Contains(l, "script"):
		return "execution"
	case strings.Contains(l, "lsass") || strings.Contains(l, "credential") || strings.Contains(l, "kerberoast"):
		return "credential_access"
	case strings.Contains(l, "lateral") || strings.Contains(l, "psexec") || strings.Contains(l, "wmi"):
		return "lateral_movement"
	case strings.Contains(l, "beacon") || strings.Contains(l, "c2"):
		return "command_and_control"
	case strings.Contains(l, "ransom") || strings.Contains(l, "shadow"):
		return "impact"
	default:
		return ""
	}
}

func strField(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func sevRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func defaultIfEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
