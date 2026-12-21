// Command refdata loads reference data — the country each address block is
// registered to and the name of each network — into PostgreSQL, then exits.
// It runs daily as a Kubernetes CronJob.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/refdata"
)

// version is set at build time with -ldflags "-X main.version=<git sha>".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "refdata:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := refdata.LoadConfig()
	if err != nil {
		return err
	}
	log := platform.NewLogger(os.Stdout, cfg.LogLevel, "refdata", version)

	// platform.Run cancels the context on SIGTERM, which aborts downloads and rolls
	// back an in-flight load, leaving the previous data in place.
	return platform.Run(context.Background(), func(ctx context.Context) error {
		pool, err := postgres.Connect(ctx, cfg.PostgresURL, "refdata", 4)
		if err != nil {
			return err
		}
		defer pool.Close()

		fetcher := refdata.NewHTTPFetcher(cfg.HTTPTimeout, cfg.MaxDownloadBytes, version)
		return refdata.NewSyncer(fetcher, refdata.NewPostgresStore(pool), cfg.MinRowRatio, log).Run(ctx)
	})
}
