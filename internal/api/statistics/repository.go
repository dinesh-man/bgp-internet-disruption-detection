package statistics

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Postgres reads counts with the API's read-only login.
type Postgres struct{ pool *pgxpool.Pool }

// NewPostgres returns the PostgreSQL repository.
func NewPostgres(pool *pgxpool.Pool) *Postgres { return &Postgres{pool: pool} }

// Counts returns, per country and kind, the incidents that started since the
// given time and how many of them are open.
func (p *Postgres) Counts(ctx context.Context, since time.Time) ([]Count, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT country, kind, count(*)::int, (count(*) FILTER (WHERE status = 'open'))::int
		FROM incidents.incidents WHERE started_at >= $1 AND country IS NOT NULL
		GROUP BY country, kind`, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Count, error) {
		var c Count
		err := row.Scan(&c.Country, &c.Kind, &c.Started, &c.Open)
		return c, err
	})
}
