//go:build !linux

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func setupAgentSignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}
