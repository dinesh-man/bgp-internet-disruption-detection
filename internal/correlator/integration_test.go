//go:build integration

package correlator

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.mongodb.org/mongo-driver/v2/bson"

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
	r.restore(0, st)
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

type memEvidence struct{ writes []EvidenceWrite }

func (m *memEvidence) Save(_ context.Context, w []EvidenceWrite) error {
	m.writes = append(m.writes, w...)
	return nil
}

type countryLookups struct{ fakeLookups }

func (countryLookups) CountryPrefixes() map[string]int { return map[string]int{"TD": 70} }

// TestEvidenceStoreIsIdempotent writes the same evidence twice to MongoDB and
// checks one document with no duplicated timeline entries.
func TestEvidenceStoreIsIdempotent(t *testing.T) {
	url := os.Getenv("MONGO_TEST_URL")
	if url == "" {
		t.Skip("MONGO_TEST_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := ConnectEvidence(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(ctx) //nolint:errcheck
	if _, err := s.coll.DeleteMany(ctx, bson.D{}); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(testRules, lookups)
	for i := 1; i <= 3; i++ {
		e.Apply(visibility(64500, i, true, t0))
	}
	_, incs := e.changes()
	w := networkEvidence(incs[0], lookups, testRules, time.Hour)
	for range 2 {
		if err := s.Save(ctx, []EvidenceWrite{w}); err != nil {
			t.Fatalf("Save() error: %v", err)
		}
	}
	var got struct {
		Hash     string          `bson:"content_hash"`
		Prefixes []bson.M        `bson:"prefixes"`
		Timeline []TimelineEntry `bson:"timeline"`
	}
	if err := s.coll.FindOne(ctx, bson.D{{Key: "_id", Value: incs[0].id}}).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.coll.CountDocuments(ctx, bson.D{}); n != 1 || got.Hash != w.Doc.ContentHash || len(got.Prefixes) != 3 || len(got.Timeline) != 4 {
		t.Fatalf("docs %d, hash %q, prefixes %d, timeline %d (want 1 doc, 3 prefixes, 4 timeline entries)", n, got.Hash, len(got.Prefixes), len(got.Timeline))
	}

	// The incident grows: the document is updated in place and the timeline only gains the new entry.
	e.Apply(visibility(64500, 4, true, t0.Add(time.Minute)))
	_, incs = e.changes()
	if err := s.Save(ctx, []EvidenceWrite{networkEvidence(incs[0], lookups, testRules, time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.coll.FindOne(ctx, bson.D{{Key: "_id", Value: incs[0].id}}).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if len(got.Prefixes) != 4 || len(got.Timeline) != 5 {
		t.Fatalf("after growth: prefixes %d timeline %d, want 4 and 5", len(got.Prefixes), len(got.Timeline))
	}
}

// TestCountryRollup runs the rollup over network incidents in bgp_test.
func TestCountryRollup(t *testing.T) {
	url := os.Getenv("POSTGRES_TEST_CORRELATOR_URL")
	if url == "" {
		t.Skip("POSTGRES_TEST_CORRELATOR_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := postgres.Connect(ctx, url, "correlator-test", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `DELETE FROM incidents.country_members; DELETE FROM incidents.incidents WHERE country = 'TD'`); err != nil {
		t.Fatal(err)
	}
	for _, n := range chad() {
		if _, err := pool.Exec(ctx, `INSERT INTO incidents.incidents (id, kind, status, asn, country, started_at, network_prefixes,
			affected_prefixes, current_prefixes, peak_prefixes, summary) VALUES ($1, 'visibility_loss', 'open', $2, 'TD', $3, $4, $5, $5, $5, 'test')`,
			n.id, int64(n.asn), n.startedAt, n.size, n.peak); err != nil {
			t.Fatal(err)
		}
	}
	ev := &memEvidence{}
	r := &CountryRollup{Pool: pool, Evidence: ev, Lookups: countryLookups{lookups}, Rules: countryRules, Retention: time.Hour,
		Metrics: NewMetrics(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for range 2 { // a second run finds the incident open and changes nothing structural
		if err := r.once(ctx); err != nil {
			t.Fatalf("once() error: %v", err)
		}
	}
	var networks, members int
	var hash string
	if err := pool.QueryRow(ctx, `SELECT networks, evidence_hash, (SELECT count(*) FROM incidents.country_members m WHERE m.country_incident_id = i.id)
		FROM incidents.incidents i WHERE kind = 'country_visibility_loss' AND country = 'TD'`).Scan(&networks, &hash, &members); err != nil {
		t.Fatal(err)
	}
	if networks != 8 || members != 8 || len(hash) != 64 || len(ev.writes) != 2 || ev.writes[0].Doc.ContentHash != hash {
		t.Fatalf("country incident: networks %d members %d hash %q evidence writes %d", networks, members, hash, len(ev.writes))
	}
}
