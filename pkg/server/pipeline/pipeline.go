package pipeline

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"time"
)

type EventType string

const (
	EventTypeProcess EventType = "process"
	EventTypeNetwork EventType = "network"
	EventTypeFile    EventType = "file"
	EventTypeDNS     EventType = "dns"
)

type RawEvent struct {
	Type        EventType   `json:"type"`
	Timestamp   time.Time   `json:"timestamp"`
	HostID      string      `json:"host_id"`
	RawData     interface{} `json:"raw_data"`
	ProcessID   int         `json:"process_id,omitempty"`
	ProcessName string      `json:"process_name,omitempty"`
	ProcessPath string      `json:"process_path,omitempty"`
	SrcIP       string      `json:"src_ip,omitempty"`
	DstIP       string      `json:"dst_ip,omitempty"`
	SrcPort     int         `json:"src_port,omitempty"`
	DstPort     int         `json:"dst_port,omitempty"`
	Protocol    string      `json:"protocol,omitempty"`
	CommandLine string      `json:"command_line,omitempty"`
	User        string      `json:"user,omitempty"`
}

type NormalizedEvent struct {
	ID            string                 `json:"id"`
	Type          EventType              `json:"type"`
	Timestamp     time.Time              `json:"timestamp"`
	HostID        string                 `json:"host_id"`
	Process       *ProcessInfo           `json:"process,omitempty"`
	Network       *NetworkInfo           `json:"network,omitempty"`
	File          *FileInfo              `json:"file,omitempty"`
	DNS           *DNSInfo               `json:"dns,omitempty"`
	EnrichedData  map[string]interface{} `json:"enriched_data,omitempty"`
	Score         int                    `json:"score"`
	RareScore     float64                `json:"rare_score"`
	Whitelisted   bool                   `json:"whitelisted"`
	CorrelationID string                 `json:"correlation_id,omitempty"`
}

type ProcessInfo struct {
	PID         int    `json:"pid"`
	PPID        int    `json:"ppid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	CommandLine string `json:"command_line"`
	User        string `json:"user"`
	Integrity   string `json:"integrity"`
	Signed      bool   `json:"signed"`
	MD5         string `json:"md5"`
	SHA256      string `json:"sha256"`
	ParentName  string `json:"parent_name"`
	CreateTime  int64  `json:"create_time"`
}

type NetworkInfo struct {
	Protocol   string `json:"protocol"`
	SrcIP      string `json:"src_ip"`
	SrcPort    int    `json:"src_port"`
	DstIP      string `json:"dst_ip"`
	DstPort    int    `json:"dst_port"`
	State      string `json:"state"`
	Hostname   string `json:"hostname"`
	Country    string `json:"country"`
	ASN        string `json:"asn"`
	ASNName    string `json:"asn_name"`
	Reputation int    `json:"reputation"`
}

type FileInfo struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	MD5       string `json:"md5"`
	SHA256    string `json:"sha256"`
	Signed    bool   `json:"signed"`
	Publisher string `json:"publisher"`
}

type DNSInfo struct {
	Query      string `json:"query"`
	Answer     string `json:"answer"`
	RecordType string `json:"record_type"`
}

type EnrichmentSource string

const (
	EnrichmentIPReputation EnrichmentSource = "ip_reputation"
	EnrichmentGeoIP        EnrichmentSource = "geoip"
	EnrichmentASN          EnrichmentSource = "asn"
	EnrichmentProcessInfo  EnrichmentSource = "process_info"
	EnrichmentFileInfo     EnrichmentSource = "file_info"
)

type EnrichmentConfig struct {
	EnableIPReputation bool   `json:"enable_ip_reputation"`
	EnableGeoIP        bool   `json:"enable_geoip"`
	EnableASN          bool   `json:"enable_asn"`
	EnableProcessInfo  bool   `json:"enable_process_info"`
	EnableFileInfo     bool   `json:"enable_file_info"`
	CloudProviderASNs  []int  `json:"cloud_provider_asns"`
	WhitelistedASNs    []int  `json:"whitelisted_asns"`
	CommonPorts        []int  `json:"common_ports"`
	AbuseIPDBAPIKey    string `json:"abuse_ipdb_api_key"`
	AbuseIPDBEnabled   bool   `json:"abuse_ipdb_enabled"`
	AlienVaultEnabled  bool   `json:"alien_vault_enabled"`
	GreyNoiseEnabled   bool   `json:"greynoise_enabled"`
}

type Pipeline struct {
	config           *EnrichmentConfig
	enrichers        []Enricher
	scorer           *DefaultScorer
	baselineChecker  *BaselineCheckerImpl
	correlator       *CorrelatorImpl
	dedup            *DeduplicatorImpl
	frequencyTracker *FrequencyTracker
	mu               sync.RWMutex
}

type Enricher interface {
	Enrich(ctx context.Context, event *NormalizedEvent) error
	Name() string
}

type FrequencyTracker struct {
	mu             sync.RWMutex
	eventCounts    map[string]int64
	lastEventTime  map[string]time.Time
	windowDuration time.Duration
}

func NewFrequencyTracker(window time.Duration) *FrequencyTracker {
	return &FrequencyTracker{
		eventCounts:    make(map[string]int64),
		lastEventTime:  make(map[string]time.Time),
		windowDuration: window,
	}
}

func (ft *FrequencyTracker) GetFrequency(key string) int64 {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	if lastTime, ok := ft.lastEventTime[key]; ok {
		if time.Since(lastTime) > ft.windowDuration {
			ft.eventCounts[key] = 0
		}
	}

	return ft.eventCounts[key]
}

func (ft *FrequencyTracker) Increment(key string) {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	ft.eventCounts[key]++
	ft.lastEventTime[key] = time.Now()
}

func NewPipeline(config *EnrichmentConfig) *Pipeline {
	p := &Pipeline{
		config:           config,
		enrichers:        make([]Enricher, 0),
		frequencyTracker: NewFrequencyTracker(24 * time.Hour),
	}

	p.setupDefaultComponents()
	p.setupDefaultEnrichers()

	return p
}

func (p *Pipeline) setupDefaultComponents() {
	p.baselineChecker = NewBaselineChecker()
	p.scorer = NewDefaultScorer(p.config)
	p.correlator = NewCorrelator()
	p.dedup = NewDeduplicator(30 * time.Second)
}

func (p *Pipeline) setupDefaultEnrichers() {
	p.enrichers = append(p.enrichers, NewIPReputationEnricher(p.config))
	p.enrichers = append(p.enrichers, NewGeoIPEnricher(p.config))
	p.enrichers = append(p.enrichers, NewASNEnricher(p.config))
	p.enrichers = append(p.enrichers, NewProcessEnricher(p.config))
}

func (p *Pipeline) ProcessEvent(ctx context.Context, raw *RawEvent) (*NormalizedEvent, bool, error) {
	normalized, err := p.normalize(raw)
	if err != nil {
		return nil, false, fmt.Errorf("normalization failed: %w", err)
	}

	if p.dedup != nil {
		deduped, isDuplicate := p.dedup.Deduplicate(normalized)
		if isDuplicate {
			return deduped, true, nil
		}
		normalized = deduped
	}

	if p.baselineChecker != nil {
		isBaseline, baselineScore, err := p.baselineChecker.CheckBaseline(ctx, normalized)
		if err != nil {
			log.Printf("Baseline check failed: %v", err)
		}
		if !isBaseline {
			normalized.EnrichedData["baseline_deviation"] = baselineScore
		}
	}

	for _, enricher := range p.enrichers {
		if err := enricher.Enrich(ctx, normalized); err != nil {
			log.Printf("Enricher %s failed: %v", enricher.Name(), err)
		}
	}

	if !normalized.Whitelisted && p.scorer != nil {
		normalized.Score = p.scorer.CalculateScore(normalized)
	}

	if p.correlator != nil {
		correlationID, err := p.correlator.Correlate(ctx, normalized)
		if err != nil {
			log.Printf("Correlation failed: %v", err)
		}
		normalized.CorrelationID = correlationID
	}

	return normalized, false, nil
}

func (p *Pipeline) normalize(raw *RawEvent) (*NormalizedEvent, error) {
	return &NormalizedEvent{
		ID:           fmt.Sprintf("%d-%d", raw.Timestamp.UnixNano(), raw.ProcessID),
		Type:         raw.Type,
		Timestamp:    raw.Timestamp,
		HostID:       raw.HostID,
		EnrichedData: make(map[string]interface{}),
	}, nil
}

func (p *Pipeline) ShouldAlert(event *NormalizedEvent) bool {
	return event.Score >= 80 && !event.Whitelisted
}

func (p *Pipeline) GetAlertLevel(score int) string {
	switch {
	case score < 30:
		return "ignore"
	case score < 60:
		return "info"
	case score < 80:
		return "warning"
	default:
		return "alert"
	}
}

func NewDefaultEnrichmentConfig() *EnrichmentConfig {
	return &EnrichmentConfig{
		EnableIPReputation: true,
		EnableGeoIP:        true,
		EnableASN:          true,
		EnableProcessInfo:  true,
		EnableFileInfo:     true,
		CloudProviderASNs: []int{
			15169,
			8075,
			13335,
			16509,
			14061,
		},
		WhitelistedASNs: []int{
			15169,
			8075,
			13335,
			16509,
		},
		CommonPorts: []int{80, 443, 8080, 53},
	}
}

func IsCloudProviderASN(asn int) bool {
	cloudASNs := map[int]bool{
		15169: true,
		8075:  true,
		13335: true,
		16509: true,
		14061: true,
		174:   true,
		3356:  true,
		6939:  true,
	}
	return cloudASNs[asn]
}

func IsPrivateIP(ip string) bool {
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
	}

	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}

	for _, cidr := range privateRanges {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(parsedIP) {
			return true
		}
	}

	return false
}
