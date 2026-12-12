package response

import (
	"path/filepath"
	"testing"
	"time"
)

func newTestAllowlistManager(t *testing.T, entries ...AllowlistEntry) *ResponseManager {
	t.Helper()
	rm := NewResponseManager(t.TempDir())
	for _, e := range entries {
		e.Enabled = true
		if err := rm.AddToAllowlist(e); err != nil {
			t.Fatalf("AddToAllowlist(%s): %v", e.Value, err)
		}
	}
	return rm
}

// El caso de uso real: tarea legítima de rclone hacia S3 marcada como falso
// positivo acotado. Otro proceso hacia el mismo dominio (exfiltración) o el
// mismo proceso hacia otro bucket NO quedan permitidos.
func TestIsAllowedCtx_ScopedDomainProcessBucket(t *testing.T) {
	rm := newTestAllowlistManager(t, AllowlistEntry{
		EntryType:   "domain",
		Value:       "s3.eu-north-1.amazonaws.com",
		Description: "dokploy backup rclone",
		ProcessName: "rclone",
		URLPrefix:   "https://s3.eu-north-1.amazonaws.com/backups-bucket/",
		HostID:      "debian13",
	})

	legit := AllowContext{
		ProcessName: "rclone",
		HostID:      "debian13",
		RawURL:      "https://s3.eu-north-1.amazonaws.com/backups-bucket/2026/12/full.tar.zst",
	}

	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", legit); !ok {
		t.Fatal("expected legit rclone upload on debian13 to backups-bucket to be allowed")
	}
	// Nombre base: el contexto puede traer la ruta completa del binario.
	legitWithFullPath := legit
	legitWithFullPath.ProcessName = "/usr/local/bin/rclone"
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", legitWithFullPath); !ok {
		t.Fatal("expected basename process match (rclone) to be allowed")
	}

	// Otro proceso (exfiltración) hacia el mismo dominio: NO permitido.
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "curl",
		HostID:      "debian13",
		RawURL:      "https://s3.eu-north-1.amazonaws.com/backups-bucket/stolen.db",
	}); ok {
		t.Fatal("expected different process (curl) to NOT be allowed")
	}

	// Mismo proceso, bucket distinto: NO permitido.
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "rclone",
		HostID:      "debian13",
		RawURL:      "https://s3.eu-north-1.amazonaws.com/other-bucket/stolen.db",
	}); ok {
		t.Fatal("expected different bucket to NOT be allowed")
	}

	// Mismo proceso y bucket, otro endpoint: NO permitido.
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "rclone",
		HostID:      "win11",
		RawURL:      "https://s3.eu-north-1.amazonaws.com/backups-bucket/full.tar.zst",
	}); ok {
		t.Fatal("expected different host to NOT be allowed")
	}

	// Contexto vacío (llamadores legacy): una entrada acotada nunca se
	// degrada a coincidencia amplia.
	if ok, _ := rm.IsAllowed("domain", "s3.eu-north-1.amazonaws.com"); ok {
		t.Fatal("scoped entry must not match legacy zero-context lookup")
	}
}

func TestIsAllowedCtx_AccessKeyCondition(t *testing.T) {
	rm := newTestAllowlistManager(t, AllowlistEntry{
		EntryType:   "domain",
		Value:       "s3.eu-north-1.amazonaws.com",
		ProcessName: "rclone",
		AccessKey:   "AKIAIOSFODNN7EXAMPLE",
	})

	// La access key aparece en la línea de comandos (config inline de rclone).
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "rclone",
		CommandLine: "rclone copy /data :s3,provider=AWS,access_key_id=AKIAIOSFODNN7EXAMPLE,secret_access_key=xxx:backups-bucket",
	}); !ok {
		t.Fatal("expected command line containing access key to be allowed")
	}

	// La access key aparece en la URL presignada.
	if ok, _ := rm.IsAllowedCtx("url", "https://s3.eu-north-1.amazonaws.com/backups-bucket/f?X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261212%2Feu-north-1%2Fs3%2Faws4_request", AllowContext{
		ProcessName: "rclone",
	}); !ok {
		t.Fatal("expected presigned URL containing access key to be allowed")
	}

	// Sin la access key en el contexto: NO permitido aunque el proceso case.
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "rclone",
		CommandLine: "rclone copy /data backups:",
	}); ok {
		t.Fatal("expected missing access key to NOT be allowed")
	}
}

func TestIsAllowedCtx_Expiry(t *testing.T) {
	exp := time.Now().Add(-time.Minute)
	rm := newTestAllowlistManager(t, AllowlistEntry{
		EntryType: "domain",
		Value:     "expired.example",
		ExpiresAt: &exp,
	})
	if ok, _ := rm.IsAllowed("domain", "expired.example"); ok {
		t.Fatal("expected expired entry to NOT match")
	}

	future := time.Now().Add(time.Hour)
	rm2 := newTestAllowlistManager(t, AllowlistEntry{
		EntryType: "domain",
		Value:     "valid.example",
		ExpiresAt: &future,
	})
	if ok, _ := rm2.IsAllowed("domain", "valid.example"); !ok {
		t.Fatal("expected non-expired entry to match")
	}
}

func TestIsAllowedCtx_URLScopedEntryRequiresPrefix(t *testing.T) {
	rm := newTestAllowlistManager(t, AllowlistEntry{
		EntryType: "domain",
		Value:     "s3.eu-north-1.amazonaws.com",
		URLPrefix: "https://s3.eu-north-1.amazonaws.com/backups-bucket/",
	})
	// Dentro del prefijo: permitido (el propio valor consultado sirve de
	// RawURL cuando el llamador no aporta uno más completo).
	if ok, _ := rm.IsAllowedCtx("url", "https://s3.eu-north-1.amazonaws.com/backups-bucket/a/b", AllowContext{}); !ok {
		t.Fatal("expected URL within prefix to be allowed")
	}
	if ok, _ := rm.IsAllowedCtx("url", "https://s3.eu-north-1.amazonaws.com/elsewhere/x", AllowContext{
		RawURL: "https://s3.eu-north-1.amazonaws.com/elsewhere/x",
	}); ok {
		t.Fatal("expected URL outside prefix to NOT be allowed")
	}
}

func TestProcessNameMatches_Basename(t *testing.T) {
	if !processNameMatches(filepath.Join("usr", "local", "bin", "rclone"), "rclone") {
		t.Fatal("expected basename match")
	}
	if !processNameMatches("RCLONE", "rclone") {
		t.Fatal("expected case-insensitive match")
	}
	if processNameMatches("rclone-config", "rclone") {
		t.Fatal("did not expect prefix-only match")
	}
}
