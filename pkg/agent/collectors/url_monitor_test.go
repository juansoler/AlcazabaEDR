package collectors

import (
	"testing"
	"time"
)

func TestURLMonitor_DomainFilteringAndDedup(t *testing.T) {
	m := NewURLMonitor()
	if isExternalDomainCandidate("localhost") || isExternalDomainCandidate("printer.local") || isExternalDomainCandidate("1.0.0.127.in-addr.arpa") {
		t.Fatal("local/arpa domains must be ignored")
	}
	if !isExternalDomainCandidate("evil-c2.example") {
		t.Fatal("external domain should be accepted")
	}

	now := time.Now()
	if !m.shouldEmit("dns:evil-c2.example", now) {
		t.Fatal("first emit should succeed")
	}
	if m.shouldEmit("dns:evil-c2.example", now.Add(time.Second)) {
		t.Fatal("duplicate within TTL should be suppressed")
	}
	if !m.shouldEmit("dns:evil-c2.example", now.Add(6*time.Minute)) {
		t.Fatal("emit after TTL should succeed")
	}
}
