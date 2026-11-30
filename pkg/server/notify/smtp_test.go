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
