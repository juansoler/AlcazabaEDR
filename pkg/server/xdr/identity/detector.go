package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	kerberoastSPNThreshold   = 5
	passwordSprayThreshold   = 6
	mfaFatigueDenyThreshold  = 4
	impossibleTravelSpeedKMH = 900.0
	dcsyncGetChangesGUID     = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	dcsyncGetChangesAllGUID  = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
)

type spnRecord struct {
	spn string
	ts  time.Time
}

type ipFailRecord struct {
	user string
	ts   time.Time
}

type geoLogin struct {
	lat float64
	lon float64
	ip  string
	ts  time.Time
}

// Engine is a stateful ITDR detector covering AD/Kerberos, Entra ID, Okta, and Google Workspace.
type Engine struct {
	mu        sync.Mutex
	profiles  map[string]*IdentityRiskProfile
	alerts    []IdentityAlert
	krbRC4    map[string][]spnRecord
	ipFails   map[string][]ipFailRecord
	lastGeo   map[string]geoLogin
	mfaDenies map[string][]time.Time
	maxAlerts int
}

// NewEngine creates a new stateful ITDR Engine.
func NewEngine() *Engine {
	return &Engine{
		profiles:  make(map[string]*IdentityRiskProfile),
		krbRC4:    make(map[string][]spnRecord),
		ipFails:   make(map[string][]ipFailRecord),
		lastGeo:   make(map[string]geoLogin),
		mfaDenies: make(map[string][]time.Time),
		maxAlerts: 500,
	}
}

// Ingest evaluates a normalized IdentityEvent and returns any triggered ITDR alerts.
func (e *Engine) Ingest(ev IdentityEvent) []IdentityAlert {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	userKey := strings.ToLower(strings.TrimSpace(ev.User))
	if userKey == "" {
		userKey = "unknown"
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	var fired []IdentityAlert
	emit := func(ruleID, title, severity, mitre, desc string, scoreAdd int) {
		h := sha256.Sum256([]byte(ruleID + "|" + userKey + "|" + ev.Timestamp.Format(time.RFC3339Nano)))
		alt := IdentityAlert{
			ID:          "itdr_" + hex.EncodeToString(h[:6]),
			RuleID:      ruleID,
			Title:       title,
			Severity:    severity,
			User:        ev.User,
			Provider:    ev.Provider,
			SourceIP:    ev.SourceIP,
			MITRE:       mitre,
			Description: desc,
			Timestamp:   ev.Timestamp,
		}
		fired = append(fired, alt)
		e.alerts = append(e.alerts, alt)
		if len(e.alerts) > e.maxAlerts {
			e.alerts = e.alerts[len(e.alerts)-e.maxAlerts:]
		}
		p := e.ensureProfileLocked(userKey, ev.User, ev.SourceIP, ev.Timestamp)
		p.RiskScore += scoreAdd
		if p.RiskScore > 100 {
			p.RiskScore = 100
		}
		p.AlertsCount++
		p.LastAlertRule = ruleID
		p.UpdatedAt = ev.Timestamp
	}

	switch strings.ToLower(ev.Action) {
	case "krb_tgs":
		// Kerberoasting: >=5 RC4 (0x17) TGS requests for distinct SPNs within 5 min.
		if strings.EqualFold(ev.Encryption, "0x17") || strings.EqualFold(ev.Encryption, "rc4") {
			cutoff := ev.Timestamp.Add(-5 * time.Minute)
			var recent []spnRecord
			seen := map[string]bool{}
			for _, r := range e.krbRC4[userKey] {
				if r.ts.After(cutoff) {
					recent = append(recent, r)
					seen[strings.ToLower(r.spn)] = true
				}
			}
			recent = append(recent, spnRecord{spn: ev.TargetSPN, ts: ev.Timestamp})
			seen[strings.ToLower(ev.TargetSPN)] = true
			e.krbRC4[userKey] = recent
			if len(seen) >= kerberoastSPNThreshold {
				emit("itdr/kerberoasting", "Kerberoasting RC4 TGS Burst Detected", "critical", "T1558.003",
					fmt.Sprintf("User %s requested %d distinct SPN tickets using RC4 (0x17) in 5m", ev.User, len(seen)), 45)
			}
		}

	case "krb_asrep":
		emit("itdr/asrep_roasting", "AS-REP Roasting (Pre-Auth Disabled)", "high", "T1558.004",
			fmt.Sprintf("TGT issued without Kerberos pre-authentication for %s", ev.User), 35)

	case "ad_replication":
		guid := strings.ToLower(ev.ReplicationID)
		if (strings.Contains(guid, dcsyncGetChangesGUID) || strings.Contains(guid, dcsyncGetChangesAllGUID)) && !strings.HasSuffix(userKey, "$") {
			emit("itdr/dcsync", "DCSync Directory Replication Attack", "critical", "T1003.006",
				fmt.Sprintf("Non-DC principal %s executed AD replication GUID %s", ev.User, ev.ReplicationID), 75)
		}

	case "login_fail":
		if ev.SourceIP != "" {
			cutoff := ev.Timestamp.Add(-10 * time.Minute)
			var recent []ipFailRecord
			users := map[string]bool{}
			for _, r := range e.ipFails[ev.SourceIP] {
				if r.ts.After(cutoff) {
					recent = append(recent, r)
					users[r.user] = true
				}
			}
			recent = append(recent, ipFailRecord{user: userKey, ts: ev.Timestamp})
			users[userKey] = true
			e.ipFails[ev.SourceIP] = recent
			if len(users) >= passwordSprayThreshold {
				emit("itdr/password_spray", "Password Spraying Detected", "high", "T1110.003",
					fmt.Sprintf("Source IP %s failed authentication against %d distinct accounts in 10m", ev.SourceIP, len(users)), 30)
			}
		}

	case "login_success":
		if ev.HasGeo {
			if prev, ok := e.lastGeo[userKey]; ok && ev.Timestamp.After(prev.ts) {
				distKM := haversineKM(prev.lat, prev.lon, ev.Lat, ev.Lon)
				hours := ev.Timestamp.Sub(prev.ts).Hours()
				if hours > 0 && distKM > 500 && distKM/hours > impossibleTravelSpeedKMH {
					emit("itdr/impossible_travel", "Impossible Travel Login Detected", "high", "T1078",
						fmt.Sprintf("User %s logged in %.0f km away in %.1fh (%.0f km/h)", ev.User, distKM, hours, distKM/hours), 40)
				}
			}
			e.lastGeo[userKey] = geoLogin{lat: ev.Lat, lon: ev.Lon, ip: ev.SourceIP, ts: ev.Timestamp}
		}

	case "mfa_deny":
		cutoff := ev.Timestamp.Add(-10 * time.Minute)
		var recent []time.Time
		for _, ts := range e.mfaDenies[userKey] {
			if ts.After(cutoff) {
				recent = append(recent, ts)
			}
		}
		e.mfaDenies[userKey] = append(recent, ev.Timestamp)

	case "mfa_approve":
		cutoff := ev.Timestamp.Add(-10 * time.Minute)
		denies := 0
		for _, ts := range e.mfaDenies[userKey] {
			if ts.After(cutoff) {
				denies++
			}
		}
		if denies >= mfaFatigueDenyThreshold {
			emit("itdr/mfa_fatigue", "MFA Fatigue / Push Bombing Accepted", "critical", "T1621",
				fmt.Sprintf("User %s approved MFA after %d rapid denials within 10m", ev.User, denies), 55)
			delete(e.mfaDenies, userKey)
		}

	case "role_grant":
		roleLower := strings.ToLower(ev.GrantedRole)
		if strings.Contains(roleLower, "domain admin") || strings.Contains(roleLower, "enterprise admin") ||
			strings.Contains(roleLower, "global administrator") || strings.Contains(roleLower, "super admin") {
			emit("itdr/privileged_escalation", "Privileged Identity Role Escalation", "high", "T1098",
				fmt.Sprintf("Privileged role %q granted to %s", ev.GrantedRole, ev.User), 40)
		}
	}

	return fired
}

// MarkAction records a session revocation or MFA enforcement on a user's risk profile.
func (e *Engine) MarkAction(user, action string) IdentityRiskProfile {
	key := strings.ToLower(strings.TrimSpace(user))
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.ensureProfileLocked(key, user, "", time.Now().UTC())
	switch action {
	case "revoke_session":
		p.SessionRevoke = true
	case "require_mfa":
		p.MFARequired = true
	}
	p.UpdatedAt = time.Now().UTC()
	return *p
}

// Profiles returns all tracked user risk profiles sorted highest-risk first.
func (e *Engine) Profiles() []IdentityRiskProfile {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]IdentityRiskProfile, 0, len(e.profiles))
	for _, p := range e.profiles {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RiskScore > out[j].RiskScore })
	return out
}

// Alerts returns recent ITDR alerts newest-first.
func (e *Engine) Alerts(limit int) []IdentityAlert {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]IdentityAlert, 0, min(len(e.alerts), limit))
	for i := len(e.alerts) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, e.alerts[i])
	}
	return out
}

// ParseGenericJSON parses either a single IdentityEvent or a JSON array of events.
func ParseGenericJSON(provider string, body []byte) ([]IdentityEvent, error) {
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		var list []IdentityEvent
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, err
		}
		for i := range list {
			if list[i].Provider == "" {
				list[i].Provider = provider
			}
		}
		return list, nil
	}
	var single IdentityEvent
	if err := json.Unmarshal(body, &single); err != nil {
		return nil, err
	}
	if single.Provider == "" {
		single.Provider = provider
	}
	return []IdentityEvent{single}, nil
}

func (e *Engine) ensureProfileLocked(key, displayUser, ip string, ts time.Time) *IdentityRiskProfile {
	p, ok := e.profiles[key]
	if !ok {
		p = &IdentityRiskProfile{User: displayUser, UpdatedAt: ts}
		e.profiles[key] = p
	}
	if ip != "" {
		p.LastIP = ip
	}
	return p
}

func haversineKM(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusKM = 6371.0
	dLat := (lat2 - lat1) * math.Pi / 180.0
	dLon := (lon2 - lon1) * math.Pi / 180.0
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(lat1*math.Pi/180.0)*math.Cos(lat2*math.Pi/180.0)*
			math.Sin(dLon/2)*math.Sin(dLon/2)
	return earthRadiusKM * 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
}
