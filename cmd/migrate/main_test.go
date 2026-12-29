package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/dinesh-man/bgp-internet-disruption-detection/migrations"
)

func TestEmbeddedMigrationsAreNumberedWithoutGaps(t *testing.T) {
	// sql.Open does not connect, so no database is needed to list the sources.
	db, err := sql.Open("pgx", "postgres://unused@localhost/unused")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	files, err := filepath.Glob("../../migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	sources := p.ListSources()
	if len(sources) == 0 || len(sources) != len(files) {
		t.Fatalf("embedded %d migrations, %d files on disk", len(sources), len(files))
	}
	for i, s := range sources {
		if s.Version != int64(i+1) {
			t.Fatalf("migration %d has version %d; versions must run 1..N without gaps", i, s.Version)
		}
	}
	if got := latest(sources); got != int64(len(files)) {
		t.Fatalf("latest = %d, want %d", got, len(files))
	}
}

func TestLatest(t *testing.T) {
	sources := []*goose.Source{{Version: 3}, {Version: 7}, {Version: 1}}
	if got := latest(sources); got != 7 {
		t.Fatalf("latest = %d, want 7", got)
	}
	if got := latest(nil); got != 0 {
		t.Fatalf("latest(nil) = %d, want 0", got)
	}
}

func TestWaitFor(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Run("returns once the target version is reached, retrying errors", func(t *testing.T) {
		replies := []struct {
			v   int64
			err error
		}{{0, errors.New("connection refused")}, {5, nil}, {7, nil}}
		calls := 0
		current := func(context.Context) (int64, error) {
			r := replies[min(calls, len(replies)-1)]
			calls++
			return r.v, r.err
		}
		if err := waitFor(context.Background(), 7, current, time.Millisecond, log); err != nil {
			t.Fatalf("waitFor: %v", err)
		}
		if calls != 3 {
			t.Fatalf("calls = %d, want 3", calls)
		}
	})
	t.Run("a newer schema is accepted", func(t *testing.T) {
		current := func(context.Context) (int64, error) { return 9, nil }
		if err := waitFor(context.Background(), 7, current, time.Millisecond, log); err != nil {
			t.Fatalf("waitFor: %v", err)
		}
	})
	t.Run("times out and says where it stopped", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		current := func(context.Context) (int64, error) { return 5, nil }
		err := waitFor(ctx, 7, current, time.Millisecond, log)
		if err == nil || err.Error() != "timed out waiting for migration 7 (version 5 of 7)" {
			t.Fatalf("waitFor error = %v", err)
		}
	})
}
