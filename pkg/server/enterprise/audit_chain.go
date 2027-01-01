package enterprise

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// AuditEntry is a single tamper-evident, SHA-256 hash-chained audit record.
type AuditEntry struct {
	Seq       int64     `json:"seq"`
	PrevHash  string    `json:"prev_hash"`
	EntryHash string    `json:"entry_hash"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource"`
	Detail    string    `json:"detail,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// HashChainedAuditLog provides cryptographic tamper detection across all SOC actions.
type HashChainedAuditLog struct {
	mu      sync.RWMutex
	entries []AuditEntry
}

// NewHashChainedAuditLog creates an empty tamper-evident audit chain.
func NewHashChainedAuditLog() *HashChainedAuditLog {
	return &HashChainedAuditLog{}
}

// Append computes SHA256(prev_hash|seq|ts|actor|action|resource|detail) and appends the entry.
func (l *HashChainedAuditLog) Append(actor, action, resource, detail string) AuditEntry {
	l.mu.Lock()
	defer l.mu.Unlock()

	seq := int64(len(l.entries) + 1)
	prev := "GENESIS"
	if len(l.entries) > 0 {
		prev = l.entries[len(l.entries)-1].EntryHash
	}
	ts := time.Now().UTC()
	entry := AuditEntry{
		Seq:       seq,
		PrevHash:  prev,
		Actor:     actor,
		Action:    action,
		Resource:  resource,
		Detail:    detail,
		Timestamp: ts,
	}
	entry.EntryHash = computeEntryHash(entry)
	l.entries = append(l.entries, entry)
	return entry
}

// VerifyChain validates every hash link from genesis to head.
// Returns (true, 0) when intact, or (false, brokenSeq) if tampering is detected.
func (l *HashChainedAuditLog) VerifyChain() (bool, int64) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	prev := "GENESIS"
	for _, e := range l.entries {
		if e.PrevHash != prev {
			return false, e.Seq
		}
		if computeEntryHash(e) != e.EntryHash {
			return false, e.Seq
		}
		prev = e.EntryHash
	}
	return true, 0
}

// List returns recent audit entries newest-first.
func (l *HashChainedAuditLog) List(limit int) []AuditEntry {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]AuditEntry, 0, min(len(l.entries), limit))
	for i := len(l.entries) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, l.entries[i])
	}
	return out
}

func computeEntryHash(e AuditEntry) string {
	payload := fmt.Sprintf("%s|%d|%s|%s|%s|%s|%s",
		e.PrevHash, e.Seq, e.Timestamp.Format(time.RFC3339Nano),
		e.Actor, e.Action, e.Resource, e.Detail)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}
