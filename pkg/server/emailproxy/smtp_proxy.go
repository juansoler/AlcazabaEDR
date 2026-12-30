package emailproxy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"strings"
	"time"
)

const (
	maxSMTPMessageBytes = 25 << 20 // 25 MiB
	maxConcurrentConns  = 64
)

// InspectorFunc inspects an incoming SMTP message and returns (block, reason).
type InspectorFunc func(ctx context.Context, from string, to []string, raw []byte) (block bool, reason string)

// SMTPProxy is an optional inline SMTP inspection proxy that blocks malicious emails before delivery.
type SMTPProxy struct {
	listenAddr   string
	upstreamAddr string
	inspector    InspectorFunc
	sem          chan struct{}
}

// NewSMTPProxy creates an SMTP inspection proxy.
func NewSMTPProxy(listenAddr, upstreamAddr string, inspector InspectorFunc) *SMTPProxy {
	return &SMTPProxy{
		listenAddr:   strings.TrimSpace(listenAddr),
		upstreamAddr: strings.TrimSpace(upstreamAddr),
		inspector:    inspector,
		sem:          make(chan struct{}, maxConcurrentConns),
	}
}

// Start listens on listenAddr and serves SMTP connections until ctx is cancelled.
func (p *SMTPProxy) Start(ctx context.Context) error {
	if p == nil || p.listenAddr == "" {
		return nil
	}
	ln, err := net.Listen("tcp", p.listenAddr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	log.Printf("SMTP inspection proxy listening on %s (upstream=%q)", p.listenAddr, p.upstreamAddr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case p.sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-p.sem }()
				p.ServeConn(ctx, c)
			}(conn)
		default:
			_, _ = conn.Write([]byte("421 4.7.0 Too many concurrent connections\r\n"))
			_ = conn.Close()
		}
	}
}

// ServeConn handles a single SMTP session over an arbitrary net.Conn (including net.Pipe in tests).
func (p *SMTPProxy) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(s string) error {
		if _, err := rw.WriteString(s + "\r\n"); err != nil {
			return err
		}
		return rw.Flush()
	}

	if err := writeLine("220 Sentinel EDR SMTP Inspection Proxy Ready"); err != nil {
		return
	}

	var mailFrom string
	var rcptTo []string

	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO"):
			_ = writeLine("250-Sentinel EDR SMTP Proxy")
			_ = writeLine("250 SIZE 26214400")
		case strings.HasPrefix(upper, "HELO"):
			_ = writeLine("250 Sentinel EDR SMTP Proxy")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			mailFrom = extractSMTPAddr(line[len("MAIL FROM:"):])
			rcptTo = nil
			_ = writeLine("250 2.1.0 Ok")
		case strings.HasPrefix(upper, "RCPT TO:"):
			rcptTo = append(rcptTo, extractSMTPAddr(line[len("RCPT TO:"):]))
			_ = writeLine("250 2.1.5 Ok")
		case upper == "RSET":
			mailFrom = ""
			rcptTo = nil
			_ = writeLine("250 2.0.0 Reset")
		case upper == "NOOP":
			_ = writeLine("250 2.0.0 Ok")
		case upper == "QUIT":
			_ = writeLine("221 2.0.0 Bye")
			return
		case upper == "DATA":
			if err := writeLine("354 End data with <CR><LF>.<CR><LF>"); err != nil {
				return
			}
			rawMsg, rErr := readSMTPData(rw.Reader)
			if rErr != nil {
				_ = writeLine("552 5.3.4 Message exceeds size limit or read error")
				return
			}
			if p.inspector != nil {
				if block, reason := p.inspector(ctx, mailFrom, rcptTo, rawMsg); block {
					mailFrom = ""
					rcptTo = nil
					msg := sanitizeSMTPLine(reason)
					_ = writeLine(fmt.Sprintf("550 5.7.1 Message rejected by Sentinel EDR: %s", msg))
					continue
				}
			}
			if p.upstreamAddr != "" {
				err := smtp.SendMail(p.upstreamAddr, nil, mailFrom, rcptTo, rawMsg)
				mailFrom = ""
				rcptTo = nil
				if err != nil {
					_ = writeLine(fmt.Sprintf("451 4.4.1 Upstream relay failed: %s", sanitizeSMTPLine(err.Error())))
					continue
				}
			} else {
				mailFrom = ""
				rcptTo = nil
			}
			_ = writeLine("250 2.0.0 Ok: message accepted")
		default:
			_ = writeLine("502 5.5.2 Command not implemented")
		}
	}
}

func sanitizeSMTPLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func readSMTPData(r *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "." {
			break
		}
		if strings.HasPrefix(trimmed, "..") {
			line = line[1:]
		}
		if buf.Len()+len(line) > maxSMTPMessageBytes {
			return nil, fmt.Errorf("message exceeds %d bytes", maxSMTPMessageBytes)
		}
		buf.WriteString(line)
	}
	return buf.Bytes(), nil
}

func extractSMTPAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if start := strings.IndexByte(s, '<'); start >= 0 {
		if end := strings.IndexByte(s[start+1:], '>'); end >= 0 {
			return strings.TrimSpace(s[start+1 : start+1+end])
		}
	}
	if sp := strings.IndexByte(s, ' '); sp >= 0 {
		s = s[:sp]
	}
	return strings.TrimSpace(s)
}
