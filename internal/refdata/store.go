package refdata

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore stores reference data in the refdata schema. The schema itself is
// created by migrations/ (applied by the migrate job); this login only reads and
// writes rows.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore returns a store using pool.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

// Counts implements Store.
func (s *PostgresStore) Counts(ctx context.Context) (Counts, error) {
	var c Counts
	err := s.pool.QueryRow(ctx,
		`SELECT (SELECT count(*) FROM refdata.address_blocks), (SELECT count(*) FROM refdata.networks)`,
	).Scan(&c.Blocks, &c.Networks)
	return c, err
}

// LatestChecksums implements Store.
func (s *PostgresStore) LatestChecksums(ctx context.Context) (map[string]string, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT DISTINCT ON (source) source, checksum FROM refdata.load_runs ORDER BY source, id DESC`)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var source, checksum string
	_, err = pgx.ForEachRow(rows, []any{&source, &checksum}, func() error {
		out[source] = checksum
		return nil
	})
	return out, err
}

// Replace implements Store. Everything happens in one transaction: readers keep
// seeing the previous data until the commit and never see a partial load. DELETE
// is used instead of TRUNCATE so readers are never blocked by a table lock.
func (s *PostgresStore) Replace(ctx context.Context, ds Dataset) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after a successful commit

	if _, err := tx.Exec(ctx, `DELETE FROM refdata.address_blocks`); err != nil {
		return fmt.Errorf("clear address_blocks: %w", err)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"refdata", "address_blocks"},
		[]string{"prefix", "country", "registry", "status", "delegated_on"},
		pgx.CopyFromSlice(len(ds.Blocks), func(i int) ([]any, error) {
			b := ds.Blocks[i]
			var delegated any
			if !b.DelegatedOn.IsZero() {
				delegated = b.DelegatedOn
			}
			return []any{b.Prefix, b.Country, b.Registry, b.Status, delegated}, nil
		}),
	); err != nil {
		return fmt.Errorf("copy address_blocks: %w", err)
	}

	if _, err := tx.Exec(ctx, `DELETE FROM refdata.networks`); err != nil {
		return fmt.Errorf("clear networks: %w", err)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"refdata", "networks"},
		[]string{"asn", "name", "org", "country"},
		pgx.CopyFromSlice(len(ds.Networks), func(i int) ([]any, error) {
			n := ds.Networks[i]
			var country any
			if n.Country != "" {
				country = n.Country
			}
			return []any{int64(n.ASN), n.Name, n.Org, country}, nil
		}),
	); err != nil {
		return fmt.Errorf("copy networks: %w", err)
	}

	batch := &pgx.Batch{}
	for _, v := range ds.Sources {
		var published any
		if !v.PublishedAt.IsZero() {
			published = v.PublishedAt
		}
		batch.Queue(`INSERT INTO refdata.load_runs (source, source_version, published_at, checksum, rows) VALUES ($1, $2, $3, $4, $5)`,
			v.Name, v.Version, published, v.Checksum, v.Rows)
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("record load runs: %w", err)
	}
	return tx.Commit(ctx)
}
