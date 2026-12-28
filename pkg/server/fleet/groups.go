package fleet

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// HostGroup represents a logical group of endpoints (e.g. "Finanzas", "Servidores Linux").
type HostGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Color       string   `json:"color,omitempty"`
	HostIDs     []string `json:"host_ids"`
	Tags        []string `json:"tags,omitempty"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func (m *Manager) saveGroupsLocked() error {
	list := make([]*HostGroup, 0, len(m.groups))
	for _, g := range m.groups {
		list = append(list, g)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt < list[j].CreatedAt
	})
	return writeJSONFile(filepath.Join(m.baseDir, "groups.json"), list)
}

func (m *Manager) ListGroups() []HostGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]HostGroup, 0, len(m.groups))
	for _, g := range m.groups {
		cp := *g
		cp.HostIDs = append([]string(nil), g.HostIDs...)
		cp.Tags = append([]string(nil), g.Tags...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (m *Manager) GetGroup(id string) (HostGroup, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.groups[id]
	if !ok {
		return HostGroup{}, false
	}
	cp := *g
	cp.HostIDs = append([]string(nil), g.HostIDs...)
	return cp, true
}

func (m *Manager) CreateGroup(g HostGroup) (HostGroup, error) {
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" {
		return HostGroup{}, fmt.Errorf("group name is required")
	}
	now := time.Now().Unix()
	if g.ID == "" {
		g.ID = newID("grp")
	}
	if g.Color == "" {
		g.Color = "#10b981"
	}
	g.HostIDs = dedupStrings(g.HostIDs)
	g.Tags = dedupStrings(g.Tags)
	g.CreatedAt = now
	g.UpdatedAt = now

	m.mu.Lock()
	defer m.mu.Unlock()
	cp := g
	m.groups[g.ID] = &cp
	if err := m.saveGroupsLocked(); err != nil {
		return HostGroup{}, err
	}
	return g, nil
}

func (m *Manager) UpdateGroup(id string, upd HostGroup) (HostGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.groups[id]
	if !ok {
		return HostGroup{}, fmt.Errorf("group %q not found", id)
	}
	if name := strings.TrimSpace(upd.Name); name != "" {
		existing.Name = name
	}
	existing.Description = upd.Description
	if upd.Color != "" {
		existing.Color = upd.Color
	}
	if upd.HostIDs != nil {
		existing.HostIDs = dedupStrings(upd.HostIDs)
	}
	if upd.Tags != nil {
		existing.Tags = dedupStrings(upd.Tags)
	}
	existing.UpdatedAt = time.Now().Unix()

	if err := m.saveGroupsLocked(); err != nil {
		return HostGroup{}, err
	}
	cp := *existing
	return cp, nil
}

func (m *Manager) DeleteGroup(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.groups[id]; !ok {
		return fmt.Errorf("group %q not found", id)
	}
	delete(m.groups, id)
	return m.saveGroupsLocked()
}

func (m *Manager) AddHostsToGroup(id string, hostIDs []string) (HostGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[id]
	if !ok {
		return HostGroup{}, fmt.Errorf("group %q not found", id)
	}
	g.HostIDs = dedupStrings(append(g.HostIDs, hostIDs...))
	g.UpdatedAt = time.Now().Unix()
	if err := m.saveGroupsLocked(); err != nil {
		return HostGroup{}, err
	}
	cp := *g
	return cp, nil
}

func (m *Manager) RemoveHostFromGroup(id, hostID string) (HostGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[id]
	if !ok {
		return HostGroup{}, fmt.Errorf("group %q not found", id)
	}
	filtered := make([]string, 0, len(g.HostIDs))
	for _, h := range g.HostIDs {
		if h != hostID {
			filtered = append(filtered, h)
		}
	}
	g.HostIDs = filtered
	g.UpdatedAt = time.Now().Unix()
	if err := m.saveGroupsLocked(); err != nil {
		return HostGroup{}, err
	}
	cp := *g
	return cp, nil
}

// GroupsForHost returns lightweight group summaries for a host.
func (m *Manager) GroupsForHost(hostID string) []HostGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []HostGroup
	for _, g := range m.groups {
		for _, h := range g.HostIDs {
			if h == hostID {
				out = append(out, HostGroup{
					ID:    g.ID,
					Name:  g.Name,
					Color: g.Color,
				})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ResolveTargetHosts expands groupIDs and merges them with explicit hostIDs.
func (m *Manager) ResolveTargetHosts(groupIDs, hostIDs []string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	all := make([]string, 0, len(hostIDs))
	all = append(all, hostIDs...)
	for _, gid := range groupIDs {
		if g, ok := m.groups[gid]; ok {
			all = append(all, g.HostIDs...)
		}
	}
	return dedupStrings(all)
}
