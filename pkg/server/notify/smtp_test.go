package notify

import (
	"net/smtp"
	"strings"
	"testing"
)

func TestSMTPNotifier_NotifyLogin(t *testing.T) {
	var sentTo []string
	var sentMsg string

	n := NewSMTPNotifier(SMTPConfig{
		Host: "smtp.example.com",
		Port: "587",
		From: "sentinel@example.com",
		To:   []string{"soc@example.com"},
	})
	n.sendFunc = func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
		sentTo = to
		sentMsg = string(msg)
		return nil
	}

	if err := n.NotifyLogin("host-01", "ssh", "root", "10.0.0.5", "success"); err != nil {
		t.Fatalf("NotifyLogin failed: %v", err)
	}
	if len(sentTo) != 1 || sentTo[0] != "soc@example.com" {
		t.Fatalf("unexpected recipients: %v", sentTo)
	}
	if !strings.Contains(sentMsg, "SSH login (success) on host-01") || !strings.Contains(sentMsg, "User: root") {
		t.Fatalf("unexpected email body:\n%s", sentMsg)
	}
}

func TestSMTPNotifier_DisabledIsNoop(t *testing.T) {
	n := NewSMTPNotifier(SMTPConfig{})
	if err := n.NotifyLogin("host-01", "system", "admin", "local", "failed"); err != nil {
		t.Fatalf("expected nil when disabled, got %v", err)
	}
}

func TestSMTPNotifier_SanitizesCRLFHeaderInjection(t *testing.T) {
	var sentMsg string
	n := NewSMTPNotifier(SMTPConfig{
		Host: "smtp.example.com",
		Port: "587",
		From: "sentinel@example.com\r\nBcc: evil@attacker.tld",
		To:   []string{"soc@example.com\r\nCc: leak@attacker.tld"},
	})
	n.sendFunc = func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
		sentMsg = string(msg)
		return nil
	}

	if err := n.Send("Alert\r\nBcc: pwn@attacker.tld", "body"); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	headerPart := strings.SplitN(sentMsg, "\r\n\r\n", 2)[0]
	for _, line := range strings.Split(headerPart, "\r\n") {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "bcc:") || strings.HasPrefix(lower, "cc:") {
			t.Fatalf("CRLF header injection succeeded: %q", headerPart)
		}
	}
}
