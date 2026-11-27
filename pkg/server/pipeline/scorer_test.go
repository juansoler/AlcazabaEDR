package pipeline

import (
	"testing"
)

func newTestScorer() *DefaultScorer {
	return NewDefaultScorer(NewDefaultEnrichmentConfig())
}

func TestScorer_NetworkReputation(t *testing.T) {
	tests := []struct {
		name       string
		reputation int
		dstPort    int
		wantMin    int
		wantMax    int
	}{
		{"malicious ip >70 adds 40", 80, 443, 40, 40},
		{"suspicious ip >40 adds 20", 50, 443, 20, 20},
		{"low rep ip >0 adds 10", 10, 443, 10, 10},
		{"clean ip adds 0", 0, 443, 0, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestScorer()
			event := &NormalizedEvent{
				Network: &NetworkInfo{
					DstIP:      "8.8.8.8",
					DstPort:    tt.dstPort,
					Reputation: tt.reputation,
				},
			}
			score := s.CalculateScore(event)
			if score < tt.wantMin || score > tt.wantMax {
				t.Errorf("score = %d, want between %d and %d", score, tt.wantMin, tt.wantMax)
			}
		})
	}
}

func TestScorer_UncommonPortAddsScore(t *testing.T) {
	s := newTestScorer()

	common := &NormalizedEvent{
		Network: &NetworkInfo{DstIP: "8.8.8.8", DstPort: 443},
	}
	uncommon := &NormalizedEvent{
		Network: &NetworkInfo{DstIP: "8.8.8.8", DstPort: 4444},
	}

	commonScore := s.CalculateScore(common)
	uncommonScore := s.CalculateScore(uncommon)

	if uncommonScore-commonScore != 10 {
		t.Errorf("uncommon port should add 10, got diff %d", uncommonScore-commonScore)
	}
}

func TestScorer_PrivateIPReducesScore(t *testing.T) {
	s := newTestScorer()

	public := &NormalizedEvent{
		Network: &NetworkInfo{DstIP: "8.8.8.8", DstPort: 443, Reputation: 50},
	}
	private := &NormalizedEvent{
		Network: &NetworkInfo{DstIP: "192.168.1.1", DstPort: 443, Reputation: 50},
	}

	publicScore := s.CalculateScore(public)
	privateScore := s.CalculateScore(private)

	if publicScore-privateScore != 10 {
		t.Errorf("private IP should reduce score by 10, got diff %d", publicScore-privateScore)
	}
}

func TestScorer_CloudProviderASNReducesScore(t *testing.T) {
	s := newTestScorer()

	noASN := &NormalizedEvent{
		Network: &NetworkInfo{DstIP: "8.8.8.8", DstPort: 443, Reputation: 50},
	}
	cloudASN := &NormalizedEvent{
		Network: &NetworkInfo{DstIP: "8.8.8.8", DstPort: 443, Reputation: 50, ASN: "AS15169"},
	}

	noASNScore := s.CalculateScore(noASN)
	cloudScore := s.CalculateScore(cloudASN)

	if noASNScore-cloudScore != 15 {
		t.Errorf("cloud ASN should reduce score by 15, got diff %d", noASNScore-cloudScore)
	}
}

func TestScorer_ProcessSignature(t *testing.T) {
	s := newTestScorer()

	unsigned := &NormalizedEvent{
		Process: &ProcessInfo{Name: "app.exe", Signed: false},
	}
	signed := &NormalizedEvent{
		Process: &ProcessInfo{Name: "app.exe", Signed: true},
	}

	unsignedScore := s.CalculateScore(unsigned)
	signedScore := s.CalculateScore(signed)

	if unsignedScore != 15 {
		t.Errorf("unsigned process should score 15, got %d", unsignedScore)
	}
	if signedScore != 0 {
		t.Errorf("signed process should score 0 (floor), got %d", signedScore)
	}
}

func TestScorer_SuspiciousProcessName(t *testing.T) {
	s := newTestScorer()

	event := &NormalizedEvent{
		Process: &ProcessInfo{Name: "svch0st.exe", Signed: true},
	}
	score := s.CalculateScore(event)

	// signed (-10) + suspicious name (+20) = 10
	if score != 10 {
		t.Errorf("masquerading process should score 10, got %d", score)
	}
}

func TestScorer_TorExitNode(t *testing.T) {
	s := newTestScorer()

	event := &NormalizedEvent{
		EnrichedData: map[string]interface{}{"tor_exit_node": true},
	}
	score := s.CalculateScore(event)

	if score != 30 {
		t.Errorf("tor exit node should add 30, got %d", score)
	}
}

func TestScorer_CapsAt100(t *testing.T) {
	s := newTestScorer()

	event := &NormalizedEvent{
		Network: &NetworkInfo{DstIP: "8.8.8.8", DstPort: 4444, Reputation: 90},
		Process: &ProcessInfo{Name: "svch0st.exe", Signed: false, Path: "C:\\Temp\\evil.exe"},
		EnrichedData: map[string]interface{}{
			"tor_exit_node":    true,
			"frequency_score":  1.0,
			"recent_execution": true,
		},
	}

	score := s.CalculateScore(event)
	if score > 100 {
		t.Errorf("score should be capped at 100, got %d", score)
	}
}

func TestScorer_NeverNegative(t *testing.T) {
	s := newTestScorer()

	event := &NormalizedEvent{
		Process: &ProcessInfo{Name: "safe.exe", Signed: true},
	}
	score := s.CalculateScore(event)

	if score < 0 {
		t.Errorf("score should never be negative, got %d", score)
	}
}
