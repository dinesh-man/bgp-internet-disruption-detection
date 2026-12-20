package platform

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sync/errgroup"
)

// Component is a long-running part of a process, such as a stream consumer or an
// HTTP server. It must return promptly once ctx is cancelled.
type Component func(ctx context.Context) error

// Run starts every component and blocks until the process receives SIGINT or SIGTERM
// or any component returns. In either case the shared context is cancelled so the
// remaining components stop, and Run waits for all of them. It returns nil on a clean
// shutdown and the first component error otherwise.
func Run(ctx context.Context, components ...Component) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	g, ctx := errgroup.WithContext(ctx)
	for _, c := range components {
		g.Go(func() error { return c(ctx) })
	}

	if err := g.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
