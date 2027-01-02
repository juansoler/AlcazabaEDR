//go:build linux

package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func setupAgentSignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	underSystemd := os.Getenv("INVOCATION_ID") != ""
	protected := !strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_TAMPER_PROTECT")), "false")
	allowManual := strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_ALLOW_MANUAL_STOP")), "true")
	if !underSystemd || !protected || allowManual {
		return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	}

	signal.Ignore(syscall.SIGHUP, syscall.SIGQUIT)
	ctx, cancel := context.WithCancel(parent)
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		for {
			select {
			case <-ctx.Done():
				signal.Stop(ch)
				return
			case sig := <-ch:
				if globalState.IsProtectionPaused() {
					log.Printf("authorized stop signal received (%v) while protection is paused", sig)
					signal.Stop(ch)
					cancel()
					return
				}
				log.Printf("ANTI-TAMPER: refused unauthorized %v while protection is active", sig)
				emitApexTelemetryEvent(
					"tamper",
					"critical",
					"Intento de detener Sentinel bloqueado",
					"Se ignoró señal "+sig.String()+" mientras la protección está activa",
					"T1562.001",
					uint32(os.Getpid()),
					"/opt/sentinel/sentinel-agent",
					100,
				)
			}
		}
	}()
	return ctx, func() {
		signal.Stop(ch)
		cancel()
	}
}
