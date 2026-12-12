package collectors

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEmailCollector_InspectsEMLAndAttachments(t *testing.T) {
	emlDir := t.TempDir()
	attDir := t.TempDir()

	pe := append([]byte("MZ\x90\x00"), make([]byte, 128)...)
	b64 := base64.StdEncoding.EncodeToString(pe)
	rawEML := fmt.Sprintf("From: \"ceo@corp.com\" <evil@attacker.tk>\r\n"+
		"Subject: Urgent\r\n"+
		"Authentication-Results: mx; spf=fail; dmarc=fail\r\n"+
		"MIME-Version: 1.0\r\n"+
		"Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n"+
		"--B1\r\nContent-Type: application/pdf; name=\"doc.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n--B1--\r\n", b64)

	emlPath := filepath.Join(emlDir, "phish.eml")
	if err := os.WriteFile(emlPath, []byte(rawEML), 0o600); err != nil {
		t.Fatal(err)
	}
	attPath := filepath.Join(attDir, "invoice.pdf.exe")
	if err := os.WriteFile(attPath, pe, 0o600); err != nil {
		t.Fatal(err)
	}

	c := &EmailCollector{
		emlDirs:        []string{emlDir},
		attachmentDirs: []string{attDir},
		interval:       time.Second,
		seen:           make(map[string]seenFileMeta),
	}

	ch := make(chan interface{}, 8)
	c.scan(context.Background(), ch, false)
	close(ch)

	var got []*EmailEventData
	for item := range ch {
		if ed, ok := item.(*EmailEventData); ok {
			got = append(got, ed)
		}
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 email events, got %d", len(got))
	}
	for _, ev := range got {
		if ev.Result == nil || ev.Result.Verdict != "block" {
			t.Fatalf("expected block verdict, got %+v", ev.Result)
		}
	}
}
