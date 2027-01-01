package siem

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

var allowedColumns = map[string]map[string]bool{
	"events": {
		"event_id": true, "host_id": true, "event_type": true, "timestamp": true,
		"pid": true, "name": true, "path": true, "command_line": true,
		"parent_name": true, "parent_pid": true, "user": true, "hash": true,
		"session_id": true, "protocol": true, "local_address": true, "local_port": true,
		"remote_address": true, "remote_port": true, "state": true, "process_name": true,
		"cpu_percent": true, "memory_bytes": true, "file_path": true, "sha256": true,
	},
	"alerts": {
		"alert_id": true, "host_id": true, "severity": true, "title": true,
		"description": true, "detection_type": true, "rule_id": true, "score": true,
		"timestamp": true, "status": true, "assigned_to": true, "resolution": true,
		"event_id": true, "detection_method": true, "source": true, "engine": true,
		"ioc_type": true, "ioc_value": true,
	},
}

// ValidateColumns verifies every referenced column belongs to the strict table allowlist.
func ValidateColumns(q *Query) error {
	cols, ok := allowedColumns[q.Source]
	if !ok {
		return fmt.Errorf("unknown source table %q", q.Source)
	}
	for _, p := range q.Where {
		if !cols[p.Field] {
			return fmt.Errorf("column %q is not allowed on %s", p.Field, q.Source)
		}
	}
	for _, c := range q.Project {
		if !cols[c] {
			return fmt.Errorf("projected column %q is not allowed on %s", c, q.Source)
		}
	}
	if q.StatsCol != "" && !cols[q.StatsCol] {
		return fmt.Errorf("stats column %q is not allowed on %s", q.StatsCol, q.Source)
	}
	for _, g := range q.GroupBy {
		if !cols[g] {
			return fmt.Errorf("group_by column %q is not allowed on %s", g, q.Source)
		}
	}
	if q.SortCol != "" && q.SortCol != "value" && q.SortCol != "count" && !cols[q.SortCol] {
		return fmt.Errorf("sort column %q is not allowed on %s", q.SortCol, q.Source)
	}
	return nil
}

// CompileToClickHouseSQL compiles a validated S-KQL Query into a safe, read-only
// ClickHouse SELECT statement with strict column allowlisting and escaped literals.
func CompileToClickHouseSQL(q *Query) (string, error) {
	if err := ValidateColumns(q); err != nil {
		return "", err
	}

	var selectExpr string
	switch {
	case q.StatsAgg != "":
		aggExpr := "count()"
		if q.StatsAgg != "count" {
			aggExpr = fmt.Sprintf("%s(%s)", q.StatsAgg, q.StatsCol)
		}
		if len(q.GroupBy) > 0 {
			selectExpr = fmt.Sprintf("%s, %s AS value", strings.Join(q.GroupBy, ", "), aggExpr)
		} else {
			selectExpr = fmt.Sprintf("%s AS value", aggExpr)
		}
	case len(q.Project) > 0:
		selectExpr = strings.Join(q.Project, ", ")
	default:
		selectExpr = "*"
	}

	var whereParts []string
	if q.Since > 0 {
		secs := int64(q.Since.Seconds())
		if secs <= 0 {
			secs = 60
		}
		whereParts = append(whereParts, fmt.Sprintf("timestamp >= now() - INTERVAL %d SECOND", secs))
	}
	if len(q.Where) > 0 {
		var expr strings.Builder
		for i, p := range q.Where {
			if i > 0 {
				join := strings.ToUpper(p.JoinOp)
				if join != "OR" {
					join = "AND"
				}
				fmt.Fprintf(&expr, " %s ", join)
			}
			if p.Negate {
				expr.WriteString("NOT ")
			}
			expr.WriteString(compilePredicateSQL(p))
		}
		whereParts = append(whereParts, "("+expr.String()+")")
	}

	sql := fmt.Sprintf("SELECT %s FROM %s", selectExpr, q.Source)
	if len(whereParts) > 0 {
		sql += " WHERE " + strings.Join(whereParts, " AND ")
	}
	if len(q.GroupBy) > 0 && q.StatsAgg != "" {
		sql += " GROUP BY " + strings.Join(q.GroupBy, ", ")
	}
	if q.SortCol != "" {
		col := q.SortCol
		if col == "count" && q.StatsAgg != "" {
			col = "value"
		}
		dir := "ASC"
		if q.SortDesc {
			dir = "DESC"
		}
		sql += fmt.Sprintf(" ORDER BY %s %s", col, dir)
	}
	limit := q.Limit
	if limit <= 0 || limit > maxLimit {
		limit = defaultLimit
	}
	sql += fmt.Sprintf(" LIMIT %d", limit)
	return sql, nil
}

func compilePredicateSQL(p Predicate) string {
	switch p.Op {
	case "==":
		if p.IsNumber {
			return fmt.Sprintf("%s = %s", p.Field, strconv.FormatFloat(p.NumVal, 'f', -1, 64))
		}
		return fmt.Sprintf("%s = '%s'", p.Field, escapeSQLString(p.Value))
	case "!=":
		if p.IsNumber {
			return fmt.Sprintf("%s != %s", p.Field, strconv.FormatFloat(p.NumVal, 'f', -1, 64))
		}
		return fmt.Sprintf("%s != '%s'", p.Field, escapeSQLString(p.Value))
	case ">", ">=", "<", "<=":
		if p.IsNumber {
			return fmt.Sprintf("%s %s %s", p.Field, p.Op, strconv.FormatFloat(p.NumVal, 'f', -1, 64))
		}
		return fmt.Sprintf("%s %s '%s'", p.Field, p.Op, escapeSQLString(p.Value))
	case "contains":
		return fmt.Sprintf("positionCaseInsensitive(%s, '%s') > 0", p.Field, escapeSQLString(p.Value))
	case "startswith":
		return fmt.Sprintf("startsWith(lower(%s), lower('%s'))", p.Field, escapeSQLString(p.Value))
	case "endswith":
		return fmt.Sprintf("endsWith(lower(%s), lower('%s'))", p.Field, escapeSQLString(p.Value))
	case "in":
		quoted := make([]string, 0, len(p.Values))
		for _, v := range p.Values {
			quoted = append(quoted, "'"+escapeSQLString(v)+"'")
		}
		return fmt.Sprintf("%s IN (%s)", p.Field, strings.Join(quoted, ", "))
	default:
		return "1 = 0"
	}
}

func escapeSQLString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

// EvalInMemory evaluates an S-KQL query against an in-memory slice of row maps.
// Used for unit tests, cached alert feeds, and non-ClickHouse fallback hunting.
func EvalInMemory(q *Query, rows []map[string]any, now time.Time) ([]map[string]any, error) {
	if err := ValidateColumns(q); err != nil {
		return nil, err
	}
	var matched []map[string]any
	cutoff := time.Time{}
	if q.Since > 0 {
		cutoff = now.Add(-q.Since)
	}
	for _, row := range rows {
		if !cutoff.IsZero() {
			if ts, ok := rowTime(row["timestamp"]); ok && ts.Before(cutoff) {
				continue
			}
		}
		if evalWhere(q.Where, row) {
			matched = append(matched, row)
		}
	}

	var result []map[string]any
	if q.StatsAgg != "" {
		groups := make(map[string][]map[string]any)
		for _, row := range matched {
			keyParts := make([]string, 0, len(q.GroupBy))
			for _, g := range q.GroupBy {
				keyParts = append(keyParts, fmt.Sprint(row[g]))
			}
			key := strings.Join(keyParts, "\x00")
			groups[key] = append(groups[key], row)
		}
		for _, grpRows := range groups {
			out := make(map[string]any)
			if len(q.GroupBy) > 0 && len(grpRows) > 0 {
				for _, g := range q.GroupBy {
					out[g] = grpRows[0][g]
				}
			}
			out["value"] = computeAgg(q.StatsAgg, q.StatsCol, grpRows)
			result = append(result, out)
		}
	} else {
		for _, row := range matched {
			if len(q.Project) > 0 {
				proj := make(map[string]any, len(q.Project))
				for _, col := range q.Project {
					proj[col] = row[col]
				}
				result = append(result, proj)
			} else {
				result = append(result, row)
			}
		}
	}

	if q.SortCol != "" {
		sortCol := q.SortCol
		if sortCol == "count" && q.StatsAgg != "" {
			sortCol = "value"
		}
		sort.SliceStable(result, func(i, j int) bool {
			cmp := compareAny(result[i][sortCol], result[j][sortCol])
			if q.SortDesc {
				return cmp > 0
			}
			return cmp < 0
		})
	}

	limit := q.Limit
	if limit <= 0 || limit > maxLimit {
		limit = defaultLimit
	}
	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

func evalWhere(preds []Predicate, row map[string]any) bool {
	if len(preds) == 0 {
		return true
	}
	acc := evalPredicate(preds[0], row)
	for i := 1; i < len(preds); i++ {
		cur := evalPredicate(preds[i], row)
		if preds[i].JoinOp == "or" {
			acc = acc || cur
		} else {
			acc = acc && cur
		}
	}
	return acc
}

func evalPredicate(p Predicate, row map[string]any) bool {
	rawVal := row[p.Field]
	res := false
	switch p.Op {
	case "==":
		if p.IsNumber {
			n, ok := toFloat(rawVal)
			res = ok && n == p.NumVal
		} else {
			res = strings.EqualFold(fmt.Sprint(rawVal), p.Value)
		}
	case "!=":
		if p.IsNumber {
			n, ok := toFloat(rawVal)
			res = !ok || n != p.NumVal
		} else {
			res = !strings.EqualFold(fmt.Sprint(rawVal), p.Value)
		}
	case ">":
		n, ok := toFloat(rawVal)
		res = ok && n > p.NumVal
	case ">=":
		n, ok := toFloat(rawVal)
		res = ok && n >= p.NumVal
	case "<":
		n, ok := toFloat(rawVal)
		res = ok && n < p.NumVal
	case "<=":
		n, ok := toFloat(rawVal)
		res = ok && n <= p.NumVal
	case "contains":
		res = strings.Contains(strings.ToLower(fmt.Sprint(rawVal)), strings.ToLower(p.Value))
	case "startswith":
		res = strings.HasPrefix(strings.ToLower(fmt.Sprint(rawVal)), strings.ToLower(p.Value))
	case "endswith":
		res = strings.HasSuffix(strings.ToLower(fmt.Sprint(rawVal)), strings.ToLower(p.Value))
	case "in":
		sv := strings.ToLower(fmt.Sprint(rawVal))
		for _, v := range p.Values {
			if sv == strings.ToLower(v) {
				res = true
				break
			}
		}
	}
	if p.Negate {
		return !res
	}
	return res
}

func computeAgg(fn, col string, rows []map[string]any) float64 {
	if fn == "count" {
		return float64(len(rows))
	}
	var vals []float64
	for _, r := range rows {
		if n, ok := toFloat(r[col]); ok {
			vals = append(vals, n)
		}
	}
	if len(vals) == 0 {
		return 0
	}
	switch fn {
	case "avg":
		sum := 0.0
		for _, v := range vals {
			sum += v
		}
		return sum / float64(len(vals))
	case "max":
		m := -math.MaxFloat64
		for _, v := range vals {
			if v > m {
				m = v
			}
		}
		return m
	case "min":
		m := math.MaxFloat64
		for _, v := range vals {
			if v < m {
				m = v
			}
		}
		return m
	}
	return 0
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case float32:
		return float64(x), true
	case float64:
		return x, true
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func rowTime(v any) (time.Time, bool) {
	switch x := v.(type) {
	case time.Time:
		return x, true
	case int64:
		if x > 1e12 {
			return time.UnixMilli(x), true
		}
		return time.Unix(x, 0), true
	case float64:
		return time.Unix(int64(x), 0), true
	default:
		return time.Time{}, false
	}
}

func compareAny(a, b any) int {
	na, oka := toFloat(a)
	nb, okb := toFloat(b)
	if oka && okb {
		switch {
		case na < nb:
			return -1
		case na > nb:
			return 1
		default:
			return 0
		}
	}
	return strings.Compare(fmt.Sprint(a), fmt.Sprint(b))
}
