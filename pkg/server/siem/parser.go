package siem

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Query is the parsed AST of an S-KQL pipeline query.
// Example: alerts | where severity == "critical" and host_id contains "SRV" | since 24h | stats count() by host_id | sort count desc | limit 50
type Query struct {
	Source   string        `json:"source"` // events | alerts
	Where    []Predicate   `json:"where,omitempty"`
	Since    time.Duration `json:"since,omitempty"`
	Project  []string      `json:"project,omitempty"`
	StatsAgg string        `json:"stats_agg,omitempty"` // count | avg | max | min
	StatsCol string        `json:"stats_col,omitempty"`
	GroupBy  []string      `json:"group_by,omitempty"`
	SortCol  string        `json:"sort_col,omitempty"`
	SortDesc bool          `json:"sort_desc"`
	Limit    int           `json:"limit"`
	RawQuery string        `json:"raw_query"`
}

// Predicate represents a single conjunctive filter condition in a `where` stage.
type Predicate struct {
	Field    string   `json:"field"`
	Op       string   `json:"op"` // == | != | > | >= | < | <= | contains | startswith | endswith | in
	Value    string   `json:"value,omitempty"`
	Values   []string `json:"values,omitempty"`
	IsNumber bool     `json:"is_number,omitempty"`
	NumVal   float64  `json:"num_val,omitempty"`
	Negate   bool     `json:"negate,omitempty"`
	JoinOp   string   `json:"join_op,omitempty"` // "" | "and" | "or"
}

const (
	defaultLimit = 100
	maxLimit     = 1000
)

var forbiddenSubstrings = []string{";", "--", "/*", "*/", "drop ", "delete ", "insert ", "update ", "alter ", "truncate ", "union "}

// Parse validates and parses an S-KQL query string into a Query AST.
func Parse(raw string) (*Query, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty S-KQL query")
	}
	lower := strings.ToLower(trimmed)
	for _, bad := range forbiddenSubstrings {
		if strings.Contains(lower, bad) {
			return nil, fmt.Errorf("forbidden SQL token %q in S-KQL query", strings.TrimSpace(bad))
		}
	}

	stages := splitOutsideQuotes(trimmed, '|')
	if len(stages) == 0 {
		return nil, errors.New("missing source table in S-KQL query")
	}

	source := strings.ToLower(strings.TrimSpace(stages[0]))
	if source != "events" && source != "alerts" {
		return nil, fmt.Errorf("unsupported S-KQL source %q (expected 'events' or 'alerts')", source)
	}

	q := &Query{
		Source:   source,
		Limit:    defaultLimit,
		RawQuery: trimmed,
	}

	for _, rawStage := range stages[1:] {
		stage := strings.TrimSpace(rawStage)
		if stage == "" {
			continue
		}
		kw, rest := splitFirstWord(stage)
		switch strings.ToLower(kw) {
		case "where":
			preds, err := parseWhere(rest)
			if err != nil {
				return nil, err
			}
			q.Where = append(q.Where, preds...)
		case "since":
			dur, err := time.ParseDuration(strings.TrimSpace(rest))
			if err != nil || dur <= 0 {
				return nil, fmt.Errorf("invalid duration %q in since clause", rest)
			}
			q.Since = dur
		case "project":
			cols := splitCSV(rest)
			if len(cols) == 0 {
				return nil, errors.New("empty project column list")
			}
			q.Project = cols
		case "stats":
			if err := parseStats(rest, q); err != nil {
				return nil, err
			}
		case "sort", "order":
			parts := strings.Fields(rest)
			if len(parts) == 0 {
				return nil, errors.New("empty sort clause")
			}
			q.SortCol = strings.ToLower(parts[0])
			if len(parts) >= 2 && strings.EqualFold(parts[1], "desc") {
				q.SortDesc = true
			} else {
				q.SortDesc = false
			}
		case "limit", "take":
			n, err := strconv.Atoi(strings.TrimSpace(rest))
			if err != nil || n <= 0 {
				return nil, fmt.Errorf("invalid limit %q", rest)
			}
			if n > maxLimit {
				n = maxLimit
			}
			q.Limit = n
		default:
			return nil, fmt.Errorf("unsupported S-KQL stage %q", kw)
		}
	}

	return q, nil
}

func parseWhere(expr string) ([]Predicate, error) {
	tokens := splitLogical(expr)
	if len(tokens) == 0 {
		return nil, errors.New("empty where clause")
	}
	var preds []Predicate
	nextJoin := ""
	for _, tok := range tokens {
		lt := strings.ToLower(strings.TrimSpace(tok))
		if lt == "and" || lt == "or" {
			nextJoin = lt
			continue
		}
		p, err := parsePredicate(tok)
		if err != nil {
			return nil, err
		}
		p.JoinOp = nextJoin
		nextJoin = "and"
		preds = append(preds, p)
	}
	return preds, nil
}

func parsePredicate(expr string) (Predicate, error) {
	s := strings.TrimSpace(expr)
	p := Predicate{}
	if strings.HasPrefix(strings.ToLower(s), "not ") {
		p.Negate = true
		s = strings.TrimSpace(s[4:])
	}

	// Support operators ordered longest-first to avoid prefix shadowing.
	ops := []string{"==", "!=", ">=", "<=", ">", "<", " contains ", " startswith ", " endswith ", " in "}
	lower := strings.ToLower(s)
	for _, op := range ops {
		idx := strings.Index(lower, op)
		if idx <= 0 {
			continue
		}
		field := strings.ToLower(strings.TrimSpace(s[:idx]))
		val := strings.TrimSpace(s[idx+len(op):])
		normOp := strings.TrimSpace(op)
		p.Field = field
		p.Op = normOp

		if normOp == "in" {
			val = strings.TrimPrefix(strings.TrimSuffix(val, ")"), "(")
			items := splitCSV(val)
			if len(items) == 0 {
				return p, fmt.Errorf("empty list in 'in' predicate: %q", expr)
			}
			for _, it := range items {
				p.Values = append(p.Values, unquote(it))
			}
			return p, nil
		}

		unq := unquote(val)
		if !isQuoted(val) {
			if n, err := strconv.ParseFloat(val, 64); err == nil {
				p.IsNumber = true
				p.NumVal = n
			}
		}
		p.Value = unq
		return p, nil
	}
	return p, fmt.Errorf("invalid predicate %q", expr)
}

func parseStats(rest string, q *Query) error {
	lower := strings.ToLower(rest)
	aggPart := rest
	if idx := strings.Index(lower, " by "); idx >= 0 {
		aggPart = strings.TrimSpace(rest[:idx])
		groupPart := strings.TrimSpace(rest[idx+4:])
		q.GroupBy = splitCSV(groupPart)
	}
	aggPart = strings.TrimSpace(aggPart)
	open := strings.IndexRune(aggPart, '(')
	close := strings.LastIndex(aggPart, ")")
	if open <= 0 || close <= open {
		return fmt.Errorf("invalid stats aggregation %q (expected count(), avg(col), max(col), min(col))", aggPart)
	}
	fn := strings.ToLower(strings.TrimSpace(aggPart[:open]))
	switch fn {
	case "count", "avg", "max", "min":
		q.StatsAgg = fn
	default:
		return fmt.Errorf("unsupported stats function %q", fn)
	}
	col := strings.ToLower(strings.TrimSpace(aggPart[open+1 : close]))
	q.StatsCol = col
	return nil
}

func splitOutsideQuotes(s string, sep rune) []string {
	var parts []string
	var cur strings.Builder
	inQ := byte(0)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQ != 0 {
			cur.WriteByte(ch)
			if ch == inQ && (i == 0 || s[i-1] != '\\') {
				inQ = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQ = ch
			cur.WriteByte(ch)
			continue
		}
		if rune(ch) == sep {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	parts = append(parts, cur.String())
	return parts
}

func splitLogical(s string) []string {
	var out []string
	var cur strings.Builder
	inQ := byte(0)
	flush := func() {
		tok := strings.TrimSpace(cur.String())
		if tok != "" {
			out = append(out, tok)
		}
		cur.Reset()
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQ != 0 {
			cur.WriteByte(ch)
			if ch == inQ && (i == 0 || s[i-1] != '\\') {
				inQ = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQ = ch
			cur.WriteByte(ch)
			continue
		}
		if len(s)-i >= 5 && strings.EqualFold(s[i:i+5], " and ") {
			flush()
			out = append(out, "and")
			i += 4
			continue
		}
		if len(s)-i >= 4 && strings.EqualFold(s[i:i+4], " or ") {
			flush()
			out = append(out, "or")
			i += 3
			continue
		}
		cur.WriteByte(ch)
	}
	flush()
	return out
}

func splitFirstWord(s string) (string, string) {
	s = strings.TrimSpace(s)
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return s, ""
	}
	return s[:idx], strings.TrimSpace(s[idx+1:])
}

func splitCSV(s string) []string {
	raw := splitOutsideQuotes(s, ',')
	var out []string
	for _, r := range raw {
		v := strings.ToLower(strings.TrimSpace(r))
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func isQuoted(s string) bool {
	return len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\''))
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if isQuoted(s) {
		return s[1 : len(s)-1]
	}
	return s
}
