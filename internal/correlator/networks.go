package correlator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Network is a network's registered name, organisation and country.
type Network struct {
	Name    string
	Org     string
	Country string
}

// Networks is an in-memory copy of refdata.networks, reloaded when the refdata
// job loads new data.
type Networks struct {
	pool    *pgxpool.Pool
	refresh time.Duration
	log     *slog.Logger

	byASN   atomic.Pointer[map[uint32]Network]
	version int64
	loaded  chan struct{}
	once    sync.Once
}

// NewNetworks returns a cache reading from pool every refresh interval.
func NewNetworks(pool *pgxpool.Pool, refresh time.Duration, log *slog.Logger) *Networks {
	return &Networks{pool: pool, refresh: refresh, log: log, loaded: make(chan struct{})}
}

// Loaded is closed once the first copy is available.
func (n *Networks) Loaded() <-chan struct{} { return n.loaded }

// Get returns a network's registered details, or zero values if unknown.
func (n *Networks) Get(asn uint32) Network {
	if m := n.byASN.Load(); m != nil {
		return (*m)[asn]
	}
	return Network{}
}

// Siblings reports whether two networks are registered to the same organisation,
// such as two AS numbers of one operator. Networks without an organisation are
// never siblings.
func (n *Networks) Siblings(a, b uint32) bool {
	oa, ob := normaliseOrg(n.Get(a).Org), normaliseOrg(n.Get(b).Org)
	return oa != "" && oa == ob
}

// CountryPrefixes returns, per registered country, the sum of its networks'
// normal prefix counts.
func (n *Networks) CountryPrefixes(size func(asn uint32) int) map[string]int {
	out := map[string]int{}
	if m := n.byASN.Load(); m != nil {
		for asn, nw := range *m {
			if nw.Country != "" {
				out[nw.Country] += size(asn)
			}
		}
	}
	return out
}

func normaliseOrg(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// Run keeps the copy current until ctx is cancelled.
func (n *Networks) Run(ctx context.Context) error {
	for {
		if err := n.reload(ctx); err != nil && ctx.Err() == nil {
			n.log.Warn("reference data reload failed; keeping current copy", "error", err)
		}
		wait := n.refresh
		if n.byASN.Load() == nil {
			wait = 10 * time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

func (n *Networks) reload(ctx context.Context) error {
	tx, err := n.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // read-only transaction
	var version int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(id), 0) FROM refdata.load_runs`).Scan(&version); err != nil {
		return fmt.Errorf("read version: %w", err)
	}
	if version == 0 {
		return errors.New("waiting for the refdata job to load reference data")
	}
	if n.byASN.Load() != nil && version == n.version {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT asn, name, org, coalesce(country, '') FROM refdata.networks`)
	if err != nil {
		return fmt.Errorf("read networks: %w", err)
	}
	m := map[uint32]Network{}
	var (
		asn int64
		nw  Network
	)
	if _, err := pgx.ForEachRow(rows, []any{&asn, &nw.Name, &nw.Org, &nw.Country}, func() error {
		m[uint32(asn)] = nw //nolint:gosec // CHECK constraint keeps asn within uint32
		return nil
	}); err != nil {
		return fmt.Errorf("read networks: %w", err)
	}
	n.byASN.Store(&m)
	n.version = version
	n.once.Do(func() { close(n.loaded) })
	n.log.Info("reference data loaded", "networks", len(m), "refdata_version", version)
	return nil
}
