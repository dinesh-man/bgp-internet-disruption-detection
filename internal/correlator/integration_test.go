//go:build integration

package correlator

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
)

// TestStoreRoundTrip saves an engine's state to bgp_test with the correlator
// login, reloads it into a new engine and checks it continues where it stopped.
func TestStoreRoundTrip(t *testing.T) {
	url := os.Getenv("POSTGRES_TEST_CORRELATOR_URL")
	if url == "" {
		t.Skip("POSTGRES_TEST_CORRELATOR_URL not set; run inside the dev container with the compose stack up")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := postgres.Connect(ctx, url, "correlator-test", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `DELETE FROM incidents.anomalies WHERE asn IN (64500, 64501); DELETE FROM incidents.incidents WHERE asn IN (64500, 64501)`); err != nil {
		t.Fatal(err)
	}
	store := NewStore(pool)
	ours := func(asn uint32) bool { return asn == 64500 || asn == 64501 }

	e := NewEngine(testRules, lookups)
	for i := 1; i <= 3; i++ {
		e.Apply(visibility(64500, i, true, t0))
	}
	e.Apply(visibility(64500, 1, false, t0.Add(time.Minute)))
	e.Apply(visibility(64501, 9, true, t0)) // below the threshold: tracked, no incident
	as, is := e.changes()
	for range 2 { // saving the same changes twice is harmless
		if err := store.Save(ctx, as, is, lookups); err != nil {
			t.Fatalf("Save() error: %v", err)
		}
	}

	var summary string
	var current, affected int
	if err := pool.QueryRow(ctx, `SELECT summary, current_prefixes, affected_prefixes FROM incidents.incidents WHERE asn = 64500`).
		Scan(&summary, &current, &affected); err != nil {
		t.Fatal(err)
	}
	if current != 2 || affected != 3 || !strings.Contains(summary, "AS64500") {
		t.Fatalf("stored incident: current %d affected %d summary %q", current, affected, summary)
	}

	st, err := store.Load(ctx, ours)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if len(st.incidents) != 1 || st.incidents[0].current != 2 || len(st.incidents[0].anomalies) != 3 ||
		len(st.open) != 1 || len(st.ended) != 1 {
		t.Fatalf("loaded state: incidents %d open %d ended %d", len(st.incidents), len(st.open), len(st.ended))
	}
	r := NewEngine(testRules, lookups)
	r.restore(st)
	r.Apply(visibility(64500, 1, true, t0.Add(2*time.Minute))) // replayed: ignored
	r.Apply(visibility(64500, 4, true, t0.Add(3*time.Minute)))
	if inc := r.networks[64500].vis; inc == nil || inc.current != 3 {
		t.Fatalf("restored incident not continued: %+v", inc)
	}

	// Least privilege: the correlator reads reference data but cannot change it or other schemas.
	if _, err := pool.Exec(ctx, `SELECT count(*) FROM refdata.networks`); err != nil {
		t.Errorf("reading reference data: %v", err)
	}
	for _, stmt := range []string{`DELETE FROM refdata.networks`, `SELECT count(*) FROM detector.checkpoints`, `DROP TABLE incidents.anomalies`} {
		if _, err := pool.Exec(ctx, stmt); err == nil || !strings.Contains(err.Error(), "permission denied") && !strings.Contains(err.Error(), "must be owner") {
			t.Errorf("%q: got %v, want permission denied", stmt, err)
		}
	}
}
