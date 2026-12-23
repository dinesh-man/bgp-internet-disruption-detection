package normalizer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/prefixtable"
)

// Refdata is an immutable, in-memory snapshot of the reference data. A new snapshot
// replaces it as a whole, so readers never see a partially loaded state.
type Refdata struct {
	Version  int64 // id of the latest refdata.load_runs row included
	LoadedAt time.Time
	blocks   *prefixtable.Table[string] // prefix -> registered country
	networks map[uint32]network
}

type network struct {
	Name    string
	Country string
}

// prefixCountry returns the country of the most specific registered block
// containing p.
func (r *Refdata) prefixCountry(p netip.Prefix) (string, bool) {
	if r == nil {
		return "", false
	}
	return r.blocks.Longest(p)
}

func (r *Refdata) network(asn uint32) (network, bool) {
	if r == nil {
		return network{}, false
	}
	n, ok := r.networks[asn]
	return n, ok
}

// RefdataStore keeps the current Refdata snapshot and reloads it when the refdata
// job has loaded a newer version.
type RefdataStore struct {
	pool    *pgxpool.Pool
	refresh time.Duration
	metrics *Metrics
	log     *slog.Logger

	current    atomic.Pointer[Refdata]
	loaded     chan struct{}
	loadedOnce sync.Once
}

// NewRefdataStore returns a store reading from pool every refresh interval.
func NewRefdataStore(pool *pgxpool.Pool, refresh time.Duration, m *Metrics, log *slog.Logger) *RefdataStore {
	return &RefdataStore{pool: pool, refresh: refresh, metrics: m, log: log, loaded: make(chan struct{})}
}

// Current returns the latest snapshot, or nil before the first load.
func (s *RefdataStore) Current() *Refdata { return s.current.Load() }

// Loaded is closed once the first snapshot is available.
func (s *RefdataStore) Loaded() <-chan struct{} { return s.loaded }

// Ready reports whether reference data is available; used as a readiness check.
func (s *RefdataStore) Ready(context.Context) error {
	if s.Current() == nil {
		return errors.New("reference data not loaded yet")
	}
	return nil
}

// Run loads reference data and keeps it current until ctx is cancelled. Until the
// refdata job has completed a first load it retries every few seconds.
func (s *RefdataStore) Run(ctx context.Context) error {
	interval := 10 * time.Second
	for {
		if err := s.reloadIfNewer(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("reference data reload failed; keeping current snapshot", "error", err)
		}
		if s.Current() != nil {
			interval = s.refresh
		}
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// reloadIfNewer loads a new snapshot when load_runs has a newer entry. The version
// check and the reads share one read-only snapshot transaction, so the tables and
// the version always match.
func (s *RefdataStore) reloadIfNewer(ctx context.Context) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // read-only transaction

	var version int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(id), 0) FROM refdata.load_runs`).Scan(&version); err != nil {
		return fmt.Errorf("read version: %w", err)
	}
	if version == 0 {
		s.log.Info("waiting for the refdata job to load reference data")
		return nil
	}
	// Any difference means new data — including a lower id after the database was
	// recreated.
	if cur := s.Current(); cur != nil && cur.Version == version {
		return nil
	}

	started := time.Now()
	r, err := load(ctx, tx, version)
	if err != nil {
		return err
	}
	s.current.Store(r)
	s.loadedOnce.Do(func() { close(s.loaded) })

	s.metrics.RefdataVersion.Set(float64(version))
	s.metrics.RefdataLoaded.Set(float64(r.LoadedAt.Unix()))
	s.metrics.RefdataEntries.WithLabelValues("address_blocks").Set(float64(r.blocks.Len()))
	s.metrics.RefdataEntries.WithLabelValues("networks").Set(float64(len(r.networks)))
	s.log.Info("reference data loaded", "refdata_version", version,
		"address_blocks", r.blocks.Len(), "networks", len(r.networks),
		"duration", time.Since(started).Round(time.Millisecond).String())
	return nil
}

func load(ctx context.Context, tx pgx.Tx, version int64) (*Refdata, error) {
	r := &Refdata{Version: version, LoadedAt: time.Now().UTC(), blocks: prefixtable.New[string](), networks: map[uint32]network{}}

	rows, err := tx.Query(ctx, `SELECT prefix, country FROM refdata.address_blocks`)
	if err != nil {
		return nil, fmt.Errorf("read address_blocks: %w", err)
	}
	var (
		prefix  netip.Prefix
		country string
	)
	if _, err := pgx.ForEachRow(rows, []any{&prefix, &country}, func() error {
		r.blocks.Insert(prefix, country)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read address_blocks: %w", err)
	}

	rows, err = tx.Query(ctx, `SELECT asn, name, coalesce(country, '') FROM refdata.networks`)
	if err != nil {
		return nil, fmt.Errorf("read networks: %w", err)
	}
	var (
		asn  int64
		name string
	)
	if _, err := pgx.ForEachRow(rows, []any{&asn, &name, &country}, func() error {
		r.networks[uint32(asn)] = network{Name: name, Country: country} //nolint:gosec // CHECK constraint keeps asn within uint32
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read networks: %w", err)
	}
	return r, nil
}
