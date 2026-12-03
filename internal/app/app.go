package app

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// Context returns a context canceled on SIGINT/SIGTERM.
func Context() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	return ctx, stop
}
