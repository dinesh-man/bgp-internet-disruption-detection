//go:build integration

package incidents

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
)

// TestPostgres writes incidents with the correlator's login and reads them with
// the API's read-only login: keyset pagination with ties on the start time,
// filters, prefixes, country members — and that the login cannot write.
func TestPostgres(t *testing.T) {
	writerURL, readerURL := os.Getenv("POSTGRES_TEST_CORRELATOR_URL"), os.Getenv("POSTGRES_TEST_API_URL")
	if writerURL == "" || readerURL == "" {
		t.Skip("test database URLs not set; run inside the dev container with the compose stack up")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	writer, err := postgres.Connect(ctx, writerURL, "api-test-writer", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader, err := postgres.Connect(ctx, readerURL, "api-test", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := writer.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	cleanup := func() {
		for _, q := range []string{`DELETE FROM incidents.country_members WHERE country_incident_id LIKE 'b1%'`,
			`DELETE FROM incidents.anomalies WHERE incident_id LIKE 'b1%'`, `DELETE FROM incidents.incidents WHERE id LIKE 'b1%'`} {
			_, _ = writer.Exec(context.Background(), q)
		}
	}
	cleanup()
	defer cleanup() // before the pools close

	now := time.Now().UTC().Truncate(time.Second)
	id := func(i int) string { return fmt.Sprintf("b1%030d", i) }
	for i := range 12 { // pairs share a start time
		exec(`INSERT INTO incidents.incidents (id, kind, status, asn, network_name, country, started_at, affected_prefixes, current_prefixes,
			peak_prefixes, summary) VALUES ($1, 'visibility_loss', $2, $3, 'NET', $4, $5, 5, 1, 5, 'report')`,
			id(i), []string{"open", "closed"}[i%2], 64900+i%3, []string{"EG", "TD"}[i%2], now.Add(-time.Duration(i/2)*time.Minute))
	}
	country := "b1" + strings.Repeat("f", 30)
	exec(`INSERT INTO incidents.incidents (id, kind, status, country, started_at, affected_prefixes, current_prefixes, peak_prefixes, networks, summary)
		VALUES ($1, 'country_visibility_loss', 'open', 'EG', $2, 10, 10, 10, 2, 'EG report')`, country, now.Add(-30*time.Second))
	exec(`INSERT INTO incidents.country_members VALUES ($1, $2), ($1, $3)`, country, id(0), id(2))
	exec(`INSERT INTO incidents.anomalies (anomaly_id, asn, kind, prefix, started_at, incident_id, baseline_peers, visible_peers, resolution)
		VALUES ('b1-anomaly', 64900, 'visibility_loss', '192.0.2.0/24', $1, $2, 300, 10, 'recovered')`, now, id(0))

	repo := NewPostgres(reader)
	since, until := now.Add(-10*time.Minute), now.Add(time.Second)
	count := map[string]int{}
	var after *shared.Cursor
	for { // pages of 3 split the pairs that share a start time
		rows, err := repo.List(ctx, Filter{Since: &since, Until: &until}, after, 3)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			count[r.ID]++
		}
		if len(rows) < 3 {
			break
		}
		last := rows[len(rows)-1]
		after = &shared.Cursor{At: last.StartedAt, ID: last.ID}
	}
	for i := range 12 {
		if count[id(i)] != 1 {
			t.Fatalf("%s returned %d times across pages; want once", id(i), count[id(i)])
		}
	}

	rows, err := repo.List(ctx, Filter{Country: "EG", Since: &since}, nil, 50)
	if err != nil || len(rows) != 7 || rows[0].ID != id(0) || rows[1].ID != country {
		t.Fatalf("EG incidents newest first: %d rows, %v", len(rows), err)
	}
	if rows, _ := repo.List(ctx, Filter{Status: "open", ASN: 64900, Since: &since}, nil, 50); len(rows) == 0 || rows[0].Status != "open" || *rows[0].ASN != 64900 {
		t.Fatalf("status and network filters: %+v", rows)
	}
	if got, err := repo.Get(ctx, country); err != nil || *got.Networks != 2 || got.ASN != nil {
		t.Fatalf("country incident: %+v %v", got, err)
	}
	if _, err := repo.Get(ctx, "b1"+strings.Repeat("0", 30)+"x"); err != shared.ErrNotFound { //nolint:errorlint // sentinel returned as is
		t.Fatalf("missing incident: %v", err)
	}
	if m, err := repo.Members(ctx, country); err != nil || len(m) != 2 {
		t.Fatalf("members: %d %v", len(m), err)
	}
	if p, err := repo.Prefixes(ctx, id(0)); err != nil || len(p) != 1 || p[0].Prefix != "192.0.2.0/24" || *p[0].Resolution != "recovered" {
		t.Fatalf("prefixes: %+v %v", p, err)
	}
	if _, err := reader.Exec(ctx, `UPDATE incidents.incidents SET summary = 'x' WHERE id = $1`, country); err == nil ||
		!strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("the api login could update incidents: %v", err)
	}
}
