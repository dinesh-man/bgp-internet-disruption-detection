//go:build integration

package statistics

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
)

// TestPostgres counts incidents per country and kind with the API's login.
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
	cleanup := func() {
		_, _ = writer.Exec(context.Background(), `DELETE FROM incidents.incidents WHERE id LIKE 'b3%'`)
	}
	cleanup()
	defer cleanup()

	now := time.Now().UTC()
	for i, x := range []struct {
		kind, status string
		age          time.Duration
	}{{"visibility_loss", "open", time.Minute}, {"visibility_loss", "closed", time.Minute}, {"possible_hijack", "open", time.Minute},
		{"visibility_loss", "open", 48 * time.Hour}} { // the last one is outside a 24 h window
		if _, err := writer.Exec(ctx, `INSERT INTO incidents.incidents (id, kind, status, asn, country, started_at, affected_prefixes,
			current_prefixes, peak_prefixes, summary) VALUES ($1, $2, $3, 64900, 'ZZ', $4, 1, 1, 1, 's')`,
			fmt.Sprintf("b3%030d", i), x.kind, x.status, now.Add(-x.age)); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := NewPostgres(reader).Counts(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Count{}
	for _, c := range counts {
		if c.Country == "ZZ" {
			got[c.Kind] = c
		}
	}
	if v := got["visibility_loss"]; v.Started != 2 || v.Open != 1 || got["possible_hijack"].Started != 1 || len(got) != 2 {
		t.Fatalf("counts for ZZ: %+v", got)
	}
}
