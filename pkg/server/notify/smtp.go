package notify

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"strings"
)

// SMTPConfig holds the configuration for sending email alerts.
type SMTPConfig struct {
	Host     string
	Port     string
	Username string
	Password string
	From     string
	To       []string
	UseTLS   bool
}

// LoadSMTPConfigFromEnv reads SMTP settings from environment variables.
// If SMTP_HOST or SMTP_TO is empty, Enabled() returns false.
func LoadSMTPConfigFromEnv() SMTPConfig {
	var to []string
	for _, addr := range strings.Split(os.Getenv("SMTP_TO"), ",") {
		if trimmed := strings.TrimSpace(addr); trimmed != "" {
			to = append(to, trimmed)
		}
	}
	port := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	if port == "" {
		port = "587"
	}
	return SMTPConfig{
		Host:     strings.TrimSpace(os.Getenv("SMTP_HOST")),
		Port:     port,
		Username: strings.TrimSpace(os.Getenv("SMTP_USER")),
		Password: os.Getenv("SMTP_PASS"),
		From:     strings.TrimSpace(os.Getenv("SMTP_FROM")),
		To:       to,
		UseTLS:   os.Getenv("SMTP_TLS") != "false",
	}
}

// Enabled reports whether enough configuration is present to send emails.
func (c SMTPConfig) Enabled() bool {
	return c.Host != "" && c.From != "" && len(c.To) > 0
}

// SMTPNotifier sends security notifications over SMTP.
type SMTPNotifier struct {
	cfg      SMTPConfig
	sendFunc func(addr string, a smtp.Auth, from string, to []string, msg []byte) error
}

// NewSMTPNotifier creates a notifier using the given configuration.
func NewSMTPNotifier(cfg SMTPConfig) *SMTPNotifier {
	return &SMTPNotifier{
		cfg:      cfg,
		sendFunc: smtp.SendMail,
	}
}

// NotifyLogin sends an email alert when a system or SSH login (or attempt) is detected.
func (n *SMTPNotifier) NotifyLogin(hostID, channel, user, sourceIP, outcome string) error {
	if !n.cfg.Enabled() {
		return nil
	}
	subject := fmt.Sprintf("[Sentinel EDR] %s login (%s) on %s", strings.ToUpper(channel), outcome, hostID)
	body := fmt.Sprintf(
		"Host: %s\r\nChannel: %s\r\nUser: %s\r\nSource IP: %s\r\nOutcome: %s\r\n",
		hostID, channel, user, sourceIP, outcome,
	)
	return n.Send(subject, body)
}

// Send dispatches a plain-text email to the configured recipients.
func (n *SMTPNotifier) Send(subject, body string) error {
	if !n.cfg.Enabled() {
		return nil
	}
	addr := net.JoinHostPort(n.cfg.Host, n.cfg.Port)
	msg := []byte(fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		n.cfg.From,
		strings.Join(n.cfg.To, ", "),
		subject,
		body,
	))

	var auth smtp.Auth
	if n.cfg.Username != "" {
		auth = smtp.PlainAuth("", n.cfg.Username, n.cfg.Password, n.cfg.Host)
	}

	if n.cfg.Port == "465" && n.cfg.UseTLS {
		return n.sendImplicitTLS(addr, auth, msg)
	}
	return n.sendFunc(addr, auth, n.cfg.From, n.cfg.To, msg)
}

func (n *SMTPNotifier) sendImplicitTLS(addr string, auth smtp.Auth, msg []byte) error {
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: n.cfg.Host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, n.cfg.Host)
	if err != nil {
		return err
	}
	defer client.Quit()

	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(n.cfg.From); err != nil {
		return err
	}
	for _, rcpt := range n.cfg.To {
		if err := client.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	return w.Close()
}
