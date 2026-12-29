// Command migrate applies the platform's PostgreSQL migrations, which are built
// into the binary, so every release carries exactly the schema it needs.
//
//	migrate up      apply pending migrations (the default; Compose and the Kubernetes Job)
//	migrate wait    block until the database has every migration of this release
//	                (Kubernetes init containers: services never start on an old schema)
//	migrate status  list applied and pending migrations
//
// Configuration: POSTGRES_URL (required), WAIT_TIMEOUT (default 10m), LOG_LEVEL.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/migrations"
)

// version is set at build time with -ldflags "-X main.version=<git sha>".
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	command := "up"
	if len(args) > 0 {
		command = args[0]
	}
	l := platform.NewEnvLoader()
	url := platform.Lookup(l, "POSTGRES_URL", "", platform.String)
	timeout := platform.Lookup(l, "WAIT_TIMEOUT", 10*time.Minute, platform.Duration)
	level := platform.Lookup(l, "LOG_LEVEL", slog.LevelInfo, platform.LogLevel)
	if err := l.Err(); err != nil {
		return err
	}
	if url == "" {
		return errors.New("POSTGRES_URL must be set")
	}
	log := platform.NewLogger(os.Stdout, level, "migrate", version)

	db, err := sql.Open("pgx", url)
	if err != nil {
		// The URL contains credentials, so it is never included in the error.
		return errors.New("invalid POSTGRES_URL")
	}
	defer db.Close()
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return err
	}
	// The session lock lets several migrate processes start at once safely: one
	// applies the migrations, the others wait for it.
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithSessionLocker(locker))
	if err != nil {
		return err
	}
	target := latest(provider.ListSources())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch command {
	case "up":
		results, err := provider.Up(ctx)
		for _, r := range results {
			log.Info("migration applied", "schema_version", r.Source.Version, "file", r.Source.Path, "duration", r.Duration)
		}
		if err != nil {
			return err
		}
		log.Info("database up to date", "schema_version", target)
		return nil
	case "wait":
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := waitFor(ctx, target, func(ctx context.Context) (int64, error) { return schemaVersion(ctx, db) }, 2*time.Second, log); err != nil {
			return err
		}
		log.Info("database has every migration of this release", "schema_version", target)
		return nil
	case "status":
		statuses, err := provider.Status(ctx)
		if err != nil {
			return err
		}
		for _, s := range statuses {
			applied := "pending"
			if s.State == goose.StateApplied {
				applied = "applied " + s.AppliedAt.UTC().Format(time.RFC3339)
			}
			fmt.Printf("%05d  %-50s %s\n", s.Source.Version, s.Source.Path, applied)
		}
		return nil
	default:
		return fmt.Errorf("unknown command %q (use up, wait or status)", command)
	}
}

// latest returns the highest migration version, the schema this release needs.
func latest(sources []*goose.Source) int64 {
	var v int64
	for _, s := range sources {
		v = max(v, s.Version)
	}
	return v
}

// schemaVersion reads the applied version without changing anything, so it works
// with a service's own login, which may only read the version table (migration 8).
// goose's own version lookup would try to create the table when it is missing.
func schemaVersion(ctx context.Context, db *sql.DB) (int64, error) {
	var v int64
	err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&v)
	return v, err
}

// waitFor polls the database version until it reaches target. Errors (database not
// reachable yet, login not created yet, no version table yet) mean "not yet".
func waitFor(ctx context.Context, target int64, current func(context.Context) (int64, error), interval time.Duration, log *slog.Logger) error {
	var last string
	for {
		v, err := current(ctx)
		if err == nil && v >= target {
			return nil
		}
		state := fmt.Sprintf("version %d of %d", v, target)
		if err != nil {
			// Not reachable, login not created yet, or no migrations applied yet.
			state = "database not ready: " + err.Error()
		}
		if state != last {
			log.Info("waiting for migrations", "state", state)
			last = state
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for migration %d (%s)", target, state)
		case <-time.After(interval):
		}
	}
}
