package common

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MaintenanceWindow defines a time-bounded, identity-verified "preaviso"
// allowing a known intensive process (backup, ETL, indexation) to consume
// high CPU or disk I/O without triggering resource-anomaly containment.
type MaintenanceWindow struct {
	ID              string   `json:"id"`
	HostID          string   `json:"host_id"` // concrete host_id or "*"
	Name            string   `json:"name"`
	ProcessPath     string   `json:"process_path"`
	ExpectedSHA256  string   `json:"expected_sha256,omitempty"`
	ExpectedSigner  string   `json:"expected_signer,omitempty"`
	UserAccount     string   `json:"user_account,omitempty"`
	AllowedPaths    []string `json:"allowed_paths,omitempty"`
	MaxCPUPercent   float64  `json:"max_cpu_percent,omitempty"`
	MaxDiskMBps     float64  `json:"max_disk_mbps,omitempty"`
	StartsAt        int64    `json:"starts_at"`
	EndsAt          int64    `json:"ends_at"`
	CronExpr        string   `json:"cron_expr,omitempty"`
	DurationMinutes int      `json:"duration_minutes,omitempty"`
	CreatedBy       string   `json:"created_by"`
	Enabled         bool     `json:"enabled"`
	CreatedAt       int64    `json:"created_at"`
	RevokedAt       int64    `json:"revoked_at,omitempty"`
}

// MaintenanceSyncPayload is pushed from the server to agents via gRPC.
type MaintenanceSyncPayload struct {
	Windows   []MaintenanceWindow `json:"windows"`
	IssuedAt  int64               `json:"issued_at"`
	Signature string              `json:"signature,omitempty"`
}

// WindowMatchInput describes a live process and its resource usage to check
// against active maintenance windows.
type WindowMatchInput struct {
	HostID      string
	ProcessPath string
	SHA256      string
	Signer      string
	SignedValid bool
	UserAccount string
	CPUPercent  float64
	DiskMBps    float64
	Now         time.Time
}

type canonicalMaintenanceBody struct {
	Windows  []MaintenanceWindow `json:"windows"`
	IssuedAt int64               `json:"issued_at"`
}

// SignMaintenancePayload signs payload's windows and timestamp with Ed25519.
func SignMaintenancePayload(privHex string, payload *MaintenanceSyncPayload) error {
	if payload == nil {
		return fmt.Errorf("nil maintenance payload")
	}
	raw, err := json.Marshal(canonicalMaintenanceBody{
		Windows:  payload.Windows,
		IssuedAt: payload.IssuedAt,
	})
	if err != nil {
		return err
	}
	sig, err := SignEd25519(privHex, raw)
	if err != nil {
		return err
	}
	payload.Signature = sig
	return nil
}

// VerifyMaintenancePayload verifies payload's Ed25519 signature against pubHex.
func VerifyMaintenancePayload(pubHex string, payload *MaintenanceSyncPayload) bool {
	if payload == nil || strings.TrimSpace(payload.Signature) == "" {
		return false
	}
	raw, err := json.Marshal(canonicalMaintenanceBody{
		Windows:  payload.Windows,
		IssuedAt: payload.IssuedAt,
	})
	if err != nil {
		return false
	}
	return VerifyEd25519(pubHex, raw, payload.Signature)
}

// NormalizeProcessPath normalizes Windows/Unix paths for consistent matching.
func NormalizeProcessPath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	slashed := filepath.ToSlash(strings.ReplaceAll(trimmed, `\`, "/"))
	return strings.ToLower(filepath.ToSlash(filepath.Clean(slashed)))
}

// IsWindowActiveAt reports whether w is enabled, unrevoked, and active at now.
func IsWindowActiveAt(w MaintenanceWindow, now time.Time) bool {
	if !w.Enabled || w.RevokedAt > 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	unixNow := now.Unix()
	if strings.TrimSpace(w.CronExpr) != "" && w.DurationMinutes > 0 {
		if w.StartsAt > 0 && unixNow < w.StartsAt {
			return false
		}
		if w.EndsAt > 0 && unixNow > w.EndsAt {
			return false
		}
		return cronWindowMatches(w.CronExpr, w.DurationMinutes, now)
	}
	if w.StartsAt <= 0 || w.EndsAt <= 0 || w.EndsAt < w.StartsAt {
		return false
	}
	return unixNow >= w.StartsAt && unixNow <= w.EndsAt
}

// MatchMaintenanceWindow returns the first active window matching all identity
// and resource quota constraints in WindowMatchInput.
func MatchMaintenanceWindow(windows []MaintenanceWindow, in WindowMatchInput) (*MaintenanceWindow, bool) {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	inPath := NormalizeProcessPath(in.ProcessPath)
	if inPath == "" {
		return nil, false
	}

	for i := range windows {
		w := windows[i]
		if w.HostID != "*" && in.HostID != "" && !strings.EqualFold(strings.TrimSpace(w.HostID), strings.TrimSpace(in.HostID)) {
			continue
		}
		if !IsWindowActiveAt(w, now) {
			continue
		}
		if NormalizeProcessPath(w.ProcessPath) != inPath {
			continue
		}
		if sha := strings.TrimSpace(w.ExpectedSHA256); sha != "" {
			if !strings.EqualFold(sha, strings.TrimSpace(in.SHA256)) {
				continue
			}
		}
		if signer := strings.TrimSpace(w.ExpectedSigner); signer != "" {
			if !in.SignedValid || !strings.Contains(strings.ToLower(in.Signer), strings.ToLower(signer)) {
				continue
			}
		}
		if user := strings.TrimSpace(w.UserAccount); user != "" {
			if !strings.EqualFold(user, strings.TrimSpace(in.UserAccount)) {
				continue
			}
		}
		if w.MaxCPUPercent > 0 && in.CPUPercent > w.MaxCPUPercent {
			continue
		}
		if w.MaxDiskMBps > 0 && in.DiskMBps > w.MaxDiskMBps {
			continue
		}
		cp := w
		return &cp, true
	}
	return nil, false
}

// MatchHostMaintenanceWindow returns the first active maintenance window for
// hostID whose CPU and disk I/O quotas allow the observed host-level load.
// This is used for host-wide UEBA telemetry that has no individual process path.
func MatchHostMaintenanceWindow(windows []MaintenanceWindow, hostID string, now time.Time, cpuPct, diskMBps float64) (*MaintenanceWindow, bool) {
	if now.IsZero() {
		now = time.Now()
	}
	for i := range windows {
		w := windows[i]
		if w.HostID != "*" && hostID != "" && !strings.EqualFold(strings.TrimSpace(w.HostID), strings.TrimSpace(hostID)) {
			continue
		}
		if !IsWindowActiveAt(w, now) {
			continue
		}
		if w.MaxCPUPercent > 0 && cpuPct > w.MaxCPUPercent {
			continue
		}
		if w.MaxDiskMBps > 0 && diskMBps > w.MaxDiskMBps {
			continue
		}
		cp := w
		return &cp, true
	}
	return nil, false
}

// cronWindowMatches checks if now falls within [trigger, trigger + durationMinutes)
// for a standard 5-field cron expression (minute hour dom month dow).
func cronWindowMatches(expr string, durationMinutes int, now time.Time) bool {
	fields := strings.Fields(expr)
	if len(fields) != 5 || durationMinutes <= 0 {
		return false
	}
	if durationMinutes > 24*60 {
		durationMinutes = 24 * 60
	}
	base := now.Truncate(time.Minute)
	for offset := 0; offset < durationMinutes; offset++ {
		candidate := base.Add(-time.Duration(offset) * time.Minute)
		if matchCronField(fields[0], candidate.Minute(), 0, 59) &&
			matchCronField(fields[1], candidate.Hour(), 0, 23) &&
			matchCronField(fields[2], candidate.Day(), 1, 31) &&
			matchCronField(fields[3], int(candidate.Month()), 1, 12) &&
			matchCronField(fields[4], int(candidate.Weekday()), 0, 6) {
			return true
		}
	}
	return false
}

func matchCronField(field string, val, minVal, maxVal int) bool {
	if field == "*" {
		return true
	}
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		step := 1
		if slash := strings.Index(part, "/"); slash != -1 {
			s, err := strconv.Atoi(part[slash+1:])
			if err != nil || s <= 0 {
				continue
			}
			step = s
			part = part[:slash]
		}
		if part == "*" {
			if (val-minVal)%step == 0 {
				return true
			}
			continue
		}
		if dash := strings.Index(part, "-"); dash != -1 {
			lo, err1 := strconv.Atoi(part[:dash])
			hi, err2 := strconv.Atoi(part[dash+1:])
			if err1 == nil && err2 == nil && lo >= minVal && hi <= maxVal && val >= lo && val <= hi && (val-lo)%step == 0 {
				return true
			}
			continue
		}
		num, err := strconv.Atoi(part)
		if err == nil {
			// Support 7 as Sunday in dow field (0-6).
			if maxVal == 6 && num == 7 {
				num = 0
			}
			if num == val {
				return true
			}
		}
	}
	return false
}
