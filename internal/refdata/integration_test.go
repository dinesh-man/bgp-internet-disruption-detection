//go:build integration

package refdata

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
)

// TestPostgresStore runs two loads against the compose PostgreSQL (database
// bgp_test, migrated by `make test-integration`), then checks the least-privilege
// grants: the refdata login cannot change the schema and the reader cannot write.
func TestPostgresStore(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool := connect(ctx, t, "POSTGRES_TEST_URL", "refdata-test")
	store := NewPostgresStore(pool)

	first := Dataset{
		Blocks: []AddressBlock{
			{Prefix: netip.MustParsePrefix("203.0.112.0/23"), Country: "IN", Registry: "apnic", Status: "assigned",
				DelegatedOn: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)},
			{Prefix: netip.MustParsePrefix("2001:db8::/32"), Country: "AU", Registry: "apnic", Status: "allocated"},
		},
		Networks: []Network{{ASN: 64500, Name: "EXAMPLE", Org: "Example Telecom", Country: "IN"}, {ASN: 64501, Name: "NO-COUNTRY"}},
		Sources:  []SourceVersion{{Name: "apnic", Version: "1", Checksum: "x", Rows: 2}},
	}
	if err := store.Replace(ctx, first); err != nil {
		t.Fatalf("Replace() error: %v", err)
	}

	second := Dataset{
		Blocks:   []AddressBlock{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Country: "US", Registry: "arin", Status: "allocated"}},
		Networks: []Network{{ASN: 15169, Name: "GOOGLE", Org: "Google LLC", Country: "US"}},
		Sources: []SourceVersion{{Name: "arin", Version: "2", Checksum: "y", Rows: 1,
			PublishedAt: time.Date(2026, 12, 21, 14, 0, 27, 0, time.UTC)}},
	}
	if err := store.Replace(ctx, second); err != nil {
		t.Fatalf("second Replace() error: %v", err)
	}

	latest, err := store.LatestChecksums(ctx)
	if err != nil {
		t.Fatalf("LatestChecksums() error: %v", err)
	}
	if latest["apnic"] != "x" || latest["arin"] != "y" {
		t.Errorf("LatestChecksums() = %v, want apnic=x arin=y", latest)
	}
	var published *time.Time
	if err := pool.QueryRow(ctx, `SELECT published_at FROM refdata.load_runs WHERE source = 'arin' ORDER BY id DESC LIMIT 1`).Scan(&published); err != nil {
		t.Fatal(err)
	}
	if published == nil || !published.Equal(second.Sources[0].PublishedAt) {
		t.Errorf("published_at = %v, want %v", published, second.Sources[0].PublishedAt)
	}
	counts, err := store.Counts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts != (Counts{Blocks: 1, Networks: 1}) {
		t.Errorf("Counts() = %+v, want the second dataset only", counts)
	}

	// Only the migrator may change the schema.
	for _, ddl := range []string{
		`CREATE TABLE refdata.not_allowed (id int)`,
		`DROP TABLE refdata.networks`,
		`ALTER TABLE refdata.networks ADD COLUMN x int`,
	} {
		if _, err := pool.Exec(ctx, ddl); err == nil || !isPermissionError(err) {
			t.Errorf("refdata login %q: error = %v, want a permission error", ddl, err)
		}
	}

	// The normalizer's read-only login can look up a covering block but cannot write.
	reader := connect(ctx, t, "POSTGRES_TEST_READER_URL", "normalizer-test")
	var country string
	if err := reader.QueryRow(ctx,
		`SELECT country FROM refdata.address_blocks WHERE prefix >>= $1::cidr`, "198.51.100.128/25",
	).Scan(&country); err != nil || country != "US" {
		t.Errorf("reader lookup = %q, %v; want US", country, err)
	}
	if _, err := reader.Exec(ctx, `DELETE FROM refdata.networks`); err == nil || !isPermissionError(err) {
		t.Errorf("reader DELETE error = %v, want a permission error", err)
	}
}

// isPermissionError reports insufficient_privilege (42501) or "must be owner" errors.
func isPermissionError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "42501" || strings.Contains(pgErr.Message, "must be owner"))
}

func connect(ctx context.Context, t *testing.T, env, app string) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv(env)
	if url == "" {
		t.Skipf("%s not set; run inside the dev container with the compose stack up", env)
	}
	pool, err := postgres.Connect(ctx, url, app, 2)
	if err != nil {
		t.Fatalf("connect %s: %v", env, err)
	}
	t.Cleanup(pool.Close)
	return pool
}
