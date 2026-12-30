package livequery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/agent/posture"
)

const (
	maxQueryLength = 1024
	maxResultRows  = 500
	osqueryTimeout = 15 * time.Second
)

// QueryResult is the structured table returned by a live endpoint query.
type QueryResult struct {
	Engine     string                   `json:"engine"` // "osquery" or "native"
	Query      string                   `json:"query"`
	Columns    []string                 `json:"columns"`
	Rows       []map[string]interface{} `json:"rows"`
	RowCount   int                      `json:"row_count"`
	DurationMs int64                    `json:"duration_ms"`
	Truncated  bool                     `json:"truncated,omitempty"`
}

var forbiddenSQLKeywords = []string{
	"DROP", "DELETE", "UPDATE", "INSERT", "CREATE", "ALTER",
	"REPLACE", "PRAGMA", "ATTACH", "DETACH", "VACUUM",
	"LOAD_EXTENSION", "INTO OUTFILE",
}

// ValidateQuery ensures the query is a single read-only SELECT statement.
func ValidateQuery(sql string) error {
	trimmed := strings.TrimSpace(sql)
	if trimmed == "" {
		return errors.New("query cannot be empty")
	}
	if len(trimmed) > maxQueryLength {
		return fmt.Errorf("query exceeds %d characters", maxQueryLength)
	}
	if strings.Contains(trimmed, ";") || strings.Contains(trimmed, "--") ||
		strings.Contains(trimmed, "/*") || strings.Contains(trimmed, "*/") {
		return errors.New("query contains forbidden SQL delimiter or comment")
	}
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(upper, "SELECT ") {
		return errors.New("only read-only SELECT queries are allowed")
	}
	for _, kw := range forbiddenSQLKeywords {
		re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(kw) + `\b`)
		if re.MatchString(upper) {
			return fmt.Errorf("forbidden SQL keyword %q", kw)
		}
	}
	return nil
}

// Execute runs a read-only SELECT query using osqueryi if available (when
// preferredEngine is "osquery" or "auto"/""), or falls back to Sentinel's
// built-in native table engine.
func Execute(ctx context.Context, query, preferredEngine string) (*QueryResult, error) {
	if err := ValidateQuery(query); err != nil {
		return nil, err
	}
	pref := strings.ToLower(strings.TrimSpace(preferredEngine))
	if pref == "" {
		pref = "auto"
	}

	start := time.Now()
	if pref == "osquery" || pref == "auto" {
		if bin := findOsqueryBinary(); bin != "" {
			res, err := executeOsquery(ctx, bin, query, start)
			if err == nil {
				return res, nil
			}
			if pref == "osquery" {
				return nil, err
			}
		} else if pref == "osquery" {
			return nil, errors.New("osqueryi binary not found on endpoint")
		}
	}

	return executeNative(query, start)
}

func findOsqueryBinary() string {
	for _, name := range []string{"osqueryi", "osqueryi.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	candidates := []string{
		`C:\Program Files\osquery\osqueryi.exe`,
		`/usr/bin/osqueryi`,
		`/usr/local/bin/osqueryi`,
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func executeOsquery(ctx context.Context, bin, query string, start time.Time) (*QueryResult, error) {
	qCtx, cancel := context.WithTimeout(ctx, osqueryTimeout)
	defer cancel()

	cmd := exec.CommandContext(qCtx, bin, "--json", query)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("osqueryi failed: %w", err)
	}

	var rows []map[string]interface{}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, fmt.Errorf("osqueryi invalid JSON: %w", err)
	}
	truncated := false
	if len(rows) > maxResultRows {
		rows = rows[:maxResultRows]
		truncated = true
	}
	return &QueryResult{
		Engine:     "osquery",
		Query:      query,
		Columns:    extractColumns(rows),
		Rows:       rows,
		RowCount:   len(rows),
		DurationMs: time.Since(start).Milliseconds(),
		Truncated:  truncated,
	}, nil
}

var nativeSelectRe = regexp.MustCompile(`(?is)^\s*SELECT\s+(.+?)\s+FROM\s+([a-zA-Z0-9_]+)(?:\s+WHERE\s+(.+?))?(?:\s+LIMIT\s+(\d+))?\s*$`)

type whereFilter struct {
	col string
	op  string
	val string
}

func executeNative(query string, start time.Time) (*QueryResult, error) {
	m := nativeSelectRe.FindStringSubmatch(query)
	if m == nil {
		return nil, errors.New("native engine supports: SELECT <cols|*> FROM <table> [WHERE col op val] [LIMIT n]")
	}

	colsRaw := strings.TrimSpace(m[1])
	table := strings.ToLower(strings.TrimSpace(m[2]))
	whereRaw := strings.TrimSpace(m[3])
	limit := maxResultRows
	if m[4] != "" {
		if parsed, err := strconv.Atoi(m[4]); err == nil && parsed > 0 {
			limit = min(parsed, maxResultRows)
		}
	}

	rows, err := loadNativeTable(table)
	if err != nil {
		return nil, err
	}

	if whereRaw != "" {
		filters, err := parseWhereClause(whereRaw)
		if err != nil {
			return nil, err
		}
		var filtered []map[string]interface{}
		for _, r := range rows {
			if matchesAllFilters(r, filters) {
				filtered = append(filtered, r)
			}
		}
		rows = filtered
	}

	truncated := false
	if len(rows) > limit {
		rows = rows[:limit]
		truncated = true
	}

	var cols []string
	if colsRaw != "*" {
		for _, c := range strings.Split(colsRaw, ",") {
			if c = strings.TrimSpace(c); c != "" {
				cols = append(cols, c)
			}
		}
		projected := make([]map[string]interface{}, len(rows))
		for i, r := range rows {
			p := make(map[string]interface{}, len(cols))
			for _, c := range cols {
				p[c] = r[strings.ToLower(c)]
			}
			projected[i] = p
		}
		rows = projected
	} else {
		cols = extractColumns(rows)
	}

	return &QueryResult{
		Engine:     "native",
		Query:      query,
		Columns:    cols,
		Rows:       rows,
		RowCount:   len(rows),
		DurationMs: time.Since(start).Milliseconds(),
		Truncated:  truncated,
	}, nil
}

func loadNativeTable(table string) ([]map[string]interface{}, error) {
	switch table {
	case "processes":
		procs, err := collectors.SnapshotProcesses()
		if err != nil {
			return nil, err
		}
		rows := make([]map[string]interface{}, 0, len(procs))
		for _, p := range procs {
			rows = append(rows, map[string]interface{}{
				"pid":          p.ProcessID,
				"ppid":         p.ParentProcessID,
				"name":         p.Name,
				"path":         p.ExePath,
				"command_line": p.CommandLine,
				"create_time":  p.CreateTime,
				"session_id":   p.SessionID,
			})
		}
		return rows, nil

	case "listening_ports":
		conns, err := collectors.SnapshotListeningPorts()
		if err != nil {
			return nil, err
		}
		rows := make([]map[string]interface{}, 0, len(conns))
		for _, c := range conns {
			rows = append(rows, map[string]interface{}{
				"protocol":      c.Protocol,
				"local_address": c.LocalAddress,
				"local_port":    c.LocalPort,
				"state":         c.State,
				"pid":           c.PID,
				"process_name":  c.ProcessName,
			})
		}
		return rows, nil

	case "network_connections":
		conns, err := collectors.SnapshotConnections()
		if err != nil {
			return nil, err
		}
		rows := make([]map[string]interface{}, 0, len(conns))
		for _, c := range conns {
			rows = append(rows, map[string]interface{}{
				"protocol":       c.Protocol,
				"local_address":  c.LocalAddress,
				"local_port":     c.LocalPort,
				"remote_address": c.RemoteAddress,
				"remote_port":    c.RemotePort,
				"state":          c.State,
				"pid":            c.PID,
				"process_name":   c.ProcessName,
			})
		}
		return rows, nil

	case "system_info":
		hostname, _ := os.Hostname()
		return []map[string]interface{}{
			{
				"hostname":   hostname,
				"os":         runtime.GOOS,
				"arch":       runtime.GOARCH,
				"num_cpu":    runtime.NumCPU(),
				"go_version": runtime.Version(),
			},
		}, nil

	case "users":
		return collectUsers(), nil

	case "startup_items":
		return collectStartupItems(), nil

	case "installed_packages":
		pkgs := posture.CollectInventory()
		rows := make([]map[string]interface{}, 0, len(pkgs))
		for _, p := range pkgs {
			rows = append(rows, map[string]interface{}{
				"name":      p.Name,
				"version":   p.Version,
				"ecosystem": p.Ecosystem,
				"source":    p.Source,
			})
		}
		return rows, nil

	case "posture_checks":
		hostname, _ := os.Hostname()
		rep := posture.RunScan(hostname)
		rows := make([]map[string]interface{}, 0, len(rep.Checks))
		for _, c := range rep.Checks {
			rows = append(rows, map[string]interface{}{
				"id":       c.ID,
				"title":    c.Title,
				"category": c.Category,
				"status":   c.Status,
				"current":  c.Current,
				"expected": c.Expected,
			})
		}
		return rows, nil

	default:
		return nil, fmt.Errorf("unknown native table %q (available: processes, listening_ports, network_connections, system_info, users, startup_items, installed_packages, posture_checks)", table)
	}
}

var whereCondRe = regexp.MustCompile(`(?is)^([a-zA-Z0-9_]+)\s*(=|!=|LIKE|CONTAINS)\s*(.+)$`)

func parseWhereClause(raw string) ([]whereFilter, error) {
	parts := regexp.MustCompile(`(?i)\s+AND\s+`).Split(raw, -1)
	filters := make([]whereFilter, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		m := whereCondRe.FindStringSubmatch(p)
		if m == nil {
			return nil, fmt.Errorf("invalid WHERE condition %q", p)
		}
		val := strings.TrimSpace(m[3])
		val = strings.Trim(val, `'"`)
		filters = append(filters, whereFilter{
			col: strings.ToLower(m[1]),
			op:  strings.ToUpper(m[2]),
			val: val,
		})
	}
	return filters, nil
}

func matchesAllFilters(row map[string]interface{}, filters []whereFilter) bool {
	for _, f := range filters {
		raw, ok := row[f.col]
		if !ok {
			return false
		}
		got := strings.ToLower(fmt.Sprintf("%v", raw))
		want := strings.ToLower(f.val)
		switch f.op {
		case "=":
			if got != want {
				return false
			}
		case "!=":
			if got == want {
				return false
			}
		case "CONTAINS":
			if !strings.Contains(got, want) {
				return false
			}
		case "LIKE":
			if !matchSQLLike(got, want) {
				return false
			}
		}
	}
	return true
}

func matchSQLLike(s, pattern string) bool {
	trimmed := strings.Trim(pattern, "%")
	switch {
	case strings.HasPrefix(pattern, "%") && strings.HasSuffix(pattern, "%"):
		return strings.Contains(s, trimmed)
	case strings.HasPrefix(pattern, "%"):
		return strings.HasSuffix(s, trimmed)
	case strings.HasSuffix(pattern, "%"):
		return strings.HasPrefix(s, trimmed)
	default:
		return s == pattern
	}
}

func extractColumns(rows []map[string]interface{}) []string {
	if len(rows) == 0 {
		return nil
	}
	cols := make([]string, 0, len(rows[0]))
	for k := range rows[0] {
		cols = append(cols, k)
	}
	sort.Strings(cols)
	return cols
}
