package emailproxy

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
)

func TestSMTPProxy_BlocksMaliciousAndAllowsClean(t *testing.T) {
	proxy := NewSMTPProxy("", "", func(ctx context.Context, from string, to []string, raw []byte) (bool, string) {
		if strings.Contains(string(raw), "evil-payload") {
			return true, "malicious attachment"
		}
		return false, ""
	})

	runSession := func(body string) string {
		serverConn, clientConn := net.Pipe()
		defer clientConn.Close()
		go proxy.ServeConn(context.Background(), serverConn)

		r := bufio.NewReader(clientConn)
		w := bufio.NewWriter(clientConn)
		readResp := func() string {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatalf("readResp: %v", err)
			}
			return line
		}
		send := func(cmd string) string {
			_, _ = w.WriteString(cmd + "\r\n")
			_ = w.Flush()
			return readResp()
		}

		if g := readResp(); !strings.HasPrefix(g, "220") {
			t.Fatalf("expected 220, got %q", g)
		}
		_ = send("HELO test.local")
		_ = send("MAIL FROM:<a@test.local>")
		_ = send("RCPT TO:<b@test.local>")
		if d := send("DATA"); !strings.HasPrefix(d, "354") {
			t.Fatalf("expected 354, got %q", d)
		}
		_, _ = w.WriteString("Subject: test\r\n\r\n" + body + "\r\n.\r\n")
		_ = w.Flush()
		resp := readResp()
		_ = send("QUIT")
		return resp
	}

	if resp := runSession("evil-payload here"); !strings.HasPrefix(resp, "550 5.7.1") {
		t.Fatalf("expected 550 reject for malicious email, got %q", resp)
	}
	if resp := runSession("hello normal message"); !strings.HasPrefix(resp, "250 2.0.0") {
		t.Fatalf("expected 250 accept for clean email, got %q", resp)
	}
}

func TestSMTPProxy_ResetsEnvelopeAfterData(t *testing.T) {
	var seenFrom []string
	proxy := NewSMTPProxy("", "", func(ctx context.Context, from string, to []string, raw []byte) (bool, string) {
		seenFrom = append(seenFrom, from)
		return false, ""
	})

	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go proxy.ServeConn(context.Background(), serverConn)

	r := bufio.NewReader(clientConn)
	w := bufio.NewWriter(clientConn)
	send := func(cmd string) string {
		_, _ = w.WriteString(cmd + "\r\n")
		_ = w.Flush()
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("readResp: %v", err)
		}
		return line
	}
	_, _ = r.ReadString('\n') // 220 banner
	_ = send("HELO test.local")
	_ = send("MAIL FROM:<first@test.local>")
	_ = send("RCPT TO:<b@test.local>")
	_ = send("DATA")
	_, _ = w.WriteString("Subject: 1\r\n\r\nhi\r\n.\r\n")
	_ = w.Flush()
	_, _ = r.ReadString('\n')

	// Second DATA without new MAIL FROM must see empty envelope sender.
	_ = send("DATA")
	_, _ = w.WriteString("Subject: 2\r\n\r\nhi\r\n.\r\n")
	_ = w.Flush()
	_, _ = r.ReadString('\n')
	_ = send("QUIT")

	if len(seenFrom) != 2 || seenFrom[0] != "first@test.local" || seenFrom[1] != "" {
		t.Fatalf("expected envelope reset after DATA, got seenFrom=%v", seenFrom)
	}
}
