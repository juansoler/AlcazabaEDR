package common

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// VirtualPatchPrefix is the HashEvent.ProcessName prefix used to transport
// virtual patching / CVE shield events without modifying the protobuf descriptor.
const VirtualPatchPrefix = "vpatch:"

// HTTPPatternRule defines one inspection pattern for an HTTP virtual patch shield.
type HTTPPatternRule struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Target          string `json:"target"`     // "uri" | "query" | "header" | "body" | "any"
	MatchType       string `json:"match_type"` // "contains" | "regex" | "path_prefix"
	Pattern         string `json:"pattern"`
	HeaderName      string `json:"header_name,omitempty"`
	CaseInsensitive bool   `json:"case_insensitive"`
}

// HTTPShieldConfig configures an external L7 reverse-proxy WAF & anti-DDoS shield
// placed in front of an unpatched HTTP/HTTPS service.
type HTTPShieldConfig struct {
	ListenAddr      string            `json:"listen_addr"`
	UpstreamAddr    string            `json:"upstream_addr"`
	BlockStatusCode int               `json:"block_status_code,omitempty"` // default 403
	RateLimitPerMin int               `json:"rate_limit_per_min,omitempty"`
	BurstSize       int               `json:"burst_size,omitempty"`
	MaxBodyBytes    int               `json:"max_body_bytes,omitempty"` // default 65536
	ProtectedPaths  []string          `json:"protected_paths,omitempty"`
	AllowedCIDRs    []string          `json:"allowed_cidrs,omitempty"`
	Patterns        []HTTPPatternRule `json:"patterns,omitempty"`
}

// NetworkShieldConfig configures OS-level firewall micro-segmentation to shield
// exposed or vulnerable network ports and block lateral movement / C2 egress.
type NetworkShieldConfig struct {
	Port         int      `json:"port"`
	Protocol     string   `json:"protocol"`  // "tcp" | "udp" | "any"
	Direction    string   `json:"direction"` // "in" | "out" | "both"
	Action       string   `json:"action"`    // "restrict_to_cidrs" | "block_all" | "block_egress_ports" | "block_cidrs"
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
	BlockedCIDRs []string `json:"blocked_cidrs,omitempty"`
	CountryCodes []string `json:"country_codes,omitempty"`
	EgressPorts  []int    `json:"egress_ports,omitempty"`
	ProcessPath  string   `json:"process_path,omitempty"`
}

// RuntimeGuardConfig defines post-exploitation behavioral containment for a
// vulnerable or unpatched service (e.g. preventing w3wp/java/php-cgi from spawning shells).
type RuntimeGuardConfig struct {
	ParentProcesses      []string `json:"parent_processes,omitempty"`
	ForbiddenChildren    []string `json:"forbidden_children,omitempty"`
	ForbiddenEgressPorts []int    `json:"forbidden_egress_ports,omitempty"`
	ForbiddenCmdPatterns []string `json:"forbidden_cmd_patterns,omitempty"`
	AllowedCmdPatterns   []string `json:"allowed_cmd_patterns,omitempty"`
	AutoContain          bool     `json:"auto_contain,omitempty"`
}

// VirtualPatchRule represents a single external mitigation rule ("virtual patch")
// covering an unpatched CVE, 0-day exploit vector, or active attack campaign.
type VirtualPatchRule struct {
	ID                string               `json:"id"`
	Name              string               `json:"name"`
	CVEID             string               `json:"cve_id,omitempty"`
	ShieldKind        string               `json:"shield_kind,omitempty"` // "cve_specific" | "compensating_guard"
	Severity          string               `json:"severity"`              // "critical" | "high" | "medium" | "low"
	Category          string               `json:"category"`              // "http_waf" | "network_port" | "runtime_guard" | "ddos_shield"
	Description       string               `json:"description,omitempty"`
	Enabled           bool                 `json:"enabled"`
	Mode              string               `json:"mode"` // "detect" | "enforce"
	TargetHosts       []string             `json:"target_hosts,omitempty"`
	TargetProducts    []string             `json:"target_products,omitempty"`
	MITRETags         []string             `json:"mitre_tags,omitempty"`
	BuiltIn           bool                 `json:"built_in,omitempty"`
	AutoBlockAttacker bool                 `json:"auto_block_attacker,omitempty"`
	HTTPShield        *HTTPShieldConfig    `json:"http_shield,omitempty"`
	NetworkShield     *NetworkShieldConfig `json:"network_shield,omitempty"`
	RuntimeGuard      *RuntimeGuardConfig  `json:"runtime_guard,omitempty"`
	CreatedAt         int64                `json:"created_at,omitempty"`
	UpdatedAt         int64                `json:"updated_at,omitempty"`
}

// VirtualPatchSyncPayload is sent by the server to an agent via sync_vpatch_rules.
type VirtualPatchSyncPayload struct {
	Rules     []VirtualPatchRule `json:"rules"`
	UpdatedAt int64              `json:"updated_at"`
}

// VirtualPatchEventPayload records a blocked, rate-limited, detected, or contained
// exploit attempt reported by an agent's virtual patching layer.
type VirtualPatchEventPayload struct {
	RuleID            string `json:"rule_id"`
	CVEID             string `json:"cve_id,omitempty"`
	RuleName          string `json:"rule_name,omitempty"`
	Layer             string `json:"layer"`        // "http_waf" | "network_port" | "runtime_guard" | "ddos_shield"
	ActionTaken       string `json:"action_taken"` // "blocked" | "rate_limited" | "detected" | "contained"
	Severity          string `json:"severity,omitempty"`
	ClientIP          string `json:"client_ip,omitempty"`
	Method            string `json:"method,omitempty"`
	Path              string `json:"path,omitempty"`
	PatternID         string `json:"pattern_id,omitempty"`
	MatchedSnippet    string `json:"matched_snippet,omitempty"`
	Upstream          string `json:"upstream,omitempty"`
	Port              int    `json:"port,omitempty"`
	ProcessName       string `json:"process_name,omitempty"`
	PID               uint32 `json:"pid,omitempty"`
	AutoBlockAttacker bool   `json:"auto_block_attacker,omitempty"`
	Timestamp         int64  `json:"timestamp"`
}

// VirtualPatchStatusReport summarizes the active shield state on an endpoint.
type VirtualPatchStatusReport struct {
	HostID           string   `json:"host_id"`
	ActiveRules      int      `json:"active_rules"`
	ActiveProxies    int      `json:"active_proxies"`
	ActiveNetRules   int      `json:"active_net_rules"`
	BlockedCount     int64    `json:"blocked_count"`
	DetectedCount    int64    `json:"detected_count"`
	RateLimitedCount int64    `json:"rate_limited_count"`
	Errors           []string `json:"errors,omitempty"`
	UpdatedAt        int64    `json:"updated_at"`
}

// EncodeVirtualPatchPayload encodes a virtual patch event for HashEvent.ProcessName.
func EncodeVirtualPatchPayload(ev VirtualPatchEventPayload) (string, error) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}
	return VirtualPatchPrefix + string(raw), nil
}

// DecodeVirtualPatchPayload decodes a virtual patch event from HashEvent.ProcessName.
func DecodeVirtualPatchPayload(encoded string) (VirtualPatchEventPayload, bool) {
	if !strings.HasPrefix(encoded, VirtualPatchPrefix) {
		return VirtualPatchEventPayload{}, false
	}
	raw := strings.TrimPrefix(encoded, VirtualPatchPrefix)
	var ev VirtualPatchEventPayload
	if err := json.Unmarshal([]byte(raw), &ev); err != nil {
		return VirtualPatchEventPayload{}, false
	}
	if strings.TrimSpace(ev.RuleID) == "" {
		return VirtualPatchEventPayload{}, false
	}
	return ev, true
}

// ValidateVirtualPatchRule validates a rule's fields, regexes, ports, and CIDRs.
func ValidateVirtualPatchRule(rule VirtualPatchRule) error {
	if strings.TrimSpace(rule.ID) == "" {
		return fmt.Errorf("vpatch rule id is required")
	}
	if strings.TrimSpace(rule.Name) == "" {
		return fmt.Errorf("vpatch rule name is required")
	}
	switch strings.ToLower(strings.TrimSpace(rule.Severity)) {
	case "critical", "high", "medium", "low":
	default:
		return fmt.Errorf("invalid severity %q (expected critical|high|medium|low)", rule.Severity)
	}
	switch strings.ToLower(strings.TrimSpace(rule.Mode)) {
	case "detect", "enforce":
	default:
		return fmt.Errorf("invalid mode %q (expected detect|enforce)", rule.Mode)
	}
	if kind := strings.ToLower(strings.TrimSpace(rule.ShieldKind)); kind != "" {
		if kind != "cve_specific" && kind != "compensating_guard" {
			return fmt.Errorf("invalid shield_kind %q (expected cve_specific|compensating_guard)", rule.ShieldKind)
		}
	}
	cat := strings.ToLower(strings.TrimSpace(rule.Category))
	switch cat {
	case "http_waf", "ddos_shield":
		if rule.HTTPShield == nil {
			return fmt.Errorf("http_shield config is required for category %q", rule.Category)
		}
		if err := validateHTTPShield(rule.HTTPShield); err != nil {
			return err
		}
	case "network_port":
		if rule.NetworkShield == nil {
			return fmt.Errorf("network_shield config is required for category %q", rule.Category)
		}
		if err := validateNetworkShield(rule.NetworkShield); err != nil {
			return err
		}
	case "runtime_guard":
		if rule.RuntimeGuard == nil {
			return fmt.Errorf("runtime_guard config is required for category %q", rule.Category)
		}
		if err := validateRuntimeGuard(rule.RuntimeGuard); err != nil {
			return err
		}
	default:
		return fmt.Errorf("invalid category %q (expected http_waf|network_port|runtime_guard|ddos_shield)", rule.Category)
	}

	// Optional secondary configs must also be valid if provided.
	if cat != "http_waf" && cat != "ddos_shield" && rule.HTTPShield != nil {
		if err := validateHTTPShield(rule.HTTPShield); err != nil {
			return err
		}
	}
	if cat != "network_port" && rule.NetworkShield != nil {
		if err := validateNetworkShield(rule.NetworkShield); err != nil {
			return err
		}
	}
	if cat != "runtime_guard" && rule.RuntimeGuard != nil {
		if err := validateRuntimeGuard(rule.RuntimeGuard); err != nil {
			return err
		}
	}
	return nil
}

func validateHTTPShield(cfg *HTTPShieldConfig) error {
	if cfg.RateLimitPerMin < 0 {
		return fmt.Errorf("rate_limit_per_min cannot be negative")
	}
	if cfg.BurstSize < 0 {
		return fmt.Errorf("burst_size cannot be negative")
	}
	if cfg.BlockStatusCode != 0 && (cfg.BlockStatusCode < 400 || cfg.BlockStatusCode > 599) {
		return fmt.Errorf("invalid block_status_code %d (expected 400..599)", cfg.BlockStatusCode)
	}
	for _, cidr := range cfg.AllowedCIDRs {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
			if net.ParseIP(strings.TrimSpace(cidr)) == nil {
				return fmt.Errorf("invalid allowed_cidr %q", cidr)
			}
		}
	}
	for _, p := range cfg.Patterns {
		if strings.TrimSpace(p.Pattern) == "" {
			return fmt.Errorf("http pattern %q cannot be empty", p.ID)
		}
		switch strings.ToLower(strings.TrimSpace(p.Target)) {
		case "uri", "query", "header", "body", "any":
		default:
			return fmt.Errorf("invalid pattern target %q", p.Target)
		}
		mt := strings.ToLower(strings.TrimSpace(p.MatchType))
		switch mt {
		case "contains", "path_prefix":
		case "regex":
			expr := p.Pattern
			if p.CaseInsensitive && !strings.HasPrefix(expr, "(?i)") {
				expr = "(?i)" + expr
			}
			if _, err := regexp.Compile(expr); err != nil {
				return fmt.Errorf("invalid regex in pattern %q: %w", p.ID, err)
			}
		default:
			return fmt.Errorf("invalid pattern match_type %q", p.MatchType)
		}
	}
	return nil
}

func validateNetworkShield(cfg *NetworkShieldConfig) error {
	proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if proto != "tcp" && proto != "udp" {
		return fmt.Errorf("invalid network protocol %q (expected tcp|udp)", cfg.Protocol)
	}
	dir := strings.ToLower(strings.TrimSpace(cfg.Direction))
	if dir != "in" && dir != "out" {
		return fmt.Errorf("invalid network direction %q (expected in|out)", cfg.Direction)
	}
	action := strings.ToLower(strings.TrimSpace(cfg.Action))
	switch action {
	case "restrict_to_cidrs", "block_all":
		if cfg.Port < 1 || cfg.Port > 65535 {
			return fmt.Errorf("invalid port %d (expected 1..65535)", cfg.Port)
		}
	case "block_egress_ports":
		if len(cfg.EgressPorts) == 0 {
			if cfg.Port < 1 || cfg.Port > 65535 {
				return fmt.Errorf("egress_ports or valid port required for block_egress_ports")
			}
		}
		for _, ep := range cfg.EgressPorts {
			if ep < 1 || ep > 65535 {
				return fmt.Errorf("invalid egress port %d (expected 1..65535)", ep)
			}
		}
	default:
		return fmt.Errorf("invalid network action %q (expected restrict_to_cidrs|block_all|block_egress_ports)", cfg.Action)
	}
	for _, cidr := range cfg.AllowedCIDRs {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
			if net.ParseIP(strings.TrimSpace(cidr)) == nil {
				return fmt.Errorf("invalid allowed_cidr %q", cidr)
			}
		}
	}
	return nil
}

func validateRuntimeGuard(cfg *RuntimeGuardConfig) error {
	if len(cfg.ParentProcesses) == 0 {
		return fmt.Errorf("runtime_guard requires at least one parent_process")
	}
	if len(cfg.ForbiddenChildren) == 0 && len(cfg.ForbiddenEgressPorts) == 0 && len(cfg.ForbiddenCmdPatterns) == 0 {
		return fmt.Errorf("runtime_guard requires at least one forbidden child, egress port, or command pattern")
	}
	for _, ep := range cfg.ForbiddenEgressPorts {
		if ep < 1 || ep > 65535 {
			return fmt.Errorf("invalid forbidden egress port %d (expected 1..65535)", ep)
		}
	}
	return nil
}
