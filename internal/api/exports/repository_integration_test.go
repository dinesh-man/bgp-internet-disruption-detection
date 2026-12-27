//go:build integration

package exports

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
)

// TestStore runs the repository against the test databases with the API's own
// logins: idempotent inserts under concurrency, NOTIFY, claiming with SKIP
// LOCKED, lease expiry, the attempt limit, filters, and result chunks with
// their TTL index.
func TestStore(t *testing.T) {
	writerURL, apiURL, mongoURL := os.Getenv("POSTGRES_TEST_CORRELATOR_URL"), os.Getenv("POSTGRES_TEST_API_URL"), os.Getenv("MONGO_TEST_API_URL")
	if writerURL == "" || apiURL == "" || mongoURL == "" {
		t.Skip("test database URLs not set; run inside the dev container with the compose stack up")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	writer, err := postgres.Connect(ctx, writerURL, "api-test-writer", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	pool, err := postgres.Connect(ctx, apiURL, "api-test", 8)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	client, err := mongo.Connect(options.Client().ApplyURI(mongoURL))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Disconnect(context.Background()) //nolint:errcheck // test cleanup
	chunks := client.Database("exports_test").Collection("chunks")
	s := NewStore(pool, client.Database("evidence_test").Collection("incidents"), chunks)

	const owner = "it-exports-owner"
	cleanup := func() {
		_, _ = writer.Exec(context.Background(), `DELETE FROM incidents.incidents WHERE id LIKE 'c7%'`)
		_, _ = chunks.DeleteMany(context.Background(), bson.D{{Key: "export_id", Value: bson.D{{Key: "$regex", Value: "^c7"}}}})
	}
	cleanup()
	defer cleanup()
	// The API's login may not delete exports; give each run its own owner instead.
	runOwner := owner + "-" + time.Now().Format("150405.000000")

	if _, err := pool.Exec(ctx, `DELETE FROM api.exports`); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("the API's login can delete exports: %v", err)
	}

	// Listen first, as the worker does.
	notified := make(chan string, 10)
	lctx, stopListen := context.WithCancel(ctx)
	ready := make(chan struct{})
	go func() {
		_ = s.Listen(lctx, func() { close(ready) }, func() { notified <- "x" })
	}()
	<-ready
	defer stopListen()

	now := time.Now().UTC().Truncate(time.Microsecond)
	r := Request{Since: now.Add(-time.Hour), Until: now.Add(time.Hour), Kinds: []string{"visibility_loss"}}
	newExport := func(id string) Export {
		return Export{ID: id, Owner: runOwner, Request: r, Status: StatusQueued, CreatedAt: time.Now().UTC().Truncate(time.Microsecond)}
	}

	// Two concurrent requests with one key: exactly one export.
	var wg sync.WaitGroup
	created := make(chan bool, 2)
	for _, id := range []string{exportID(t), exportID(t)} {
		wg.Go(func() {
			_, _, c, err := s.Insert(ctx, newExport(id), "same-key", "h1")
			if err != nil {
				t.Error(err)
			}
			created <- c
		})
	}
	wg.Wait()
	close(created)
	n := 0
	for c := range created {
		if c {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d exports created for one idempotency key", n)
	}
	first, hash, err := s.ByKey(ctx, runOwner, "same-key")
	if err != nil || hash != "h1" || first.Request.Kinds[0] != "visibility_loss" {
		t.Fatalf("by key: %+v %s %v", first, hash, err)
	}
	select {
	case <-notified:
	case <-time.After(5 * time.Second):
		t.Fatal("no NOTIFY for a queued export")
	}
	if p, _ := s.Pending(ctx, runOwner); p != 1 {
		t.Errorf("pending: %d", p)
	}

	// Concurrent workers: one gets it, the other nothing.
	claims := make(chan bool, 4)
	for range 4 {
		wg.Go(func() {
			_, ok, err := s.Claim(ctx, time.Hour)
			if err != nil {
				t.Error(err)
			}
			claims <- ok
		})
	}
	wg.Wait()
	close(claims)
	got := 0
	for ok := range claims {
		if ok {
			got++
		}
	}
	if got != 1 {
		t.Fatalf("%d workers claimed one export", got)
	}

	// A lease that ran out is claimed again; after MaxAttempts the export fails.
	if _, err := pool.Exec(ctx, `UPDATE api.exports SET lease_until = now() - interval '1 second' WHERE id = $1`, first.ID); err != nil {
		t.Fatal(err)
	}
	if e, ok, err := s.Claim(ctx, time.Hour); err != nil || !ok || e.ID != first.ID {
		t.Fatalf("expired lease not reclaimed: %v %v", ok, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE api.exports SET lease_until = now() - interval '1 second', attempts = $2 WHERE id = $1`, first.ID, MaxAttempts); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Claim(ctx, time.Hour); ok {
		t.Error("an export past its attempts was claimed")
	}
	if e, _ := s.Get(ctx, runOwner, first.ID); e.Status != StatusFailed || e.Error == nil {
		t.Errorf("after the attempt limit: %s", e.Status)
	}
	if _, err := s.Get(ctx, "someone-else", first.ID); err == nil {
		t.Error("someone else's export was returned")
	}

	// Filters, evidence lookups and chunks.
	for i, kind := range []string{"visibility_loss", "possible_hijack", "visibility_loss"} {
		if _, err := writer.Exec(ctx, `INSERT INTO incidents.incidents (id, kind, status, asn, network_name, started_at, affected_prefixes,
			current_prefixes, peak_prefixes, summary) VALUES ($1, $2, 'closed', 64500, 'NET', $3, 1, 0, 1, 'report')`,
			"c7"+strings.Repeat(string(rune('0'+i)), 30), kind, now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	var ids []string
	if err := s.Incidents(ctx, r, func(i IncidentRow) error { ids = append(ids, i.ID); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] >= ids[1] {
		t.Errorf("filtered incidents, oldest first: %v", ids)
	}
	if docs, err := s.Evidence(ctx, ids); err != nil || len(docs) != 0 {
		t.Errorf("evidence of incidents without any: %v %v", docs, err)
	}

	second := newExport(exportID(t))
	if _, _, _, err := s.Insert(ctx, second, "", "h2"); err != nil {
		t.Fatal(err)
	}
	expires := now.Add(time.Hour)
	for seq, lines := range [][]string{{`{"type":"manifest"}`, `{"n":1}`}, {`{"type":"end","incidents":1}`}} {
		if err := s.WriteChunk(ctx, second.ID, seq, lines, expires); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.WriteChunk(ctx, second.ID, 0, []string{"dup"}, expires); err == nil {
		t.Error("a duplicate chunk was accepted")
	}
	var lines []string
	_ = s.Lines(ctx, second.ID, func(l string) error { lines = append(lines, l); return nil })
	if len(lines) != 3 || lines[2] != `{"type":"end","incidents":1}` {
		t.Errorf("lines: %v", lines)
	}
	if err := s.Finish(ctx, second.ID, 1, 2, expires); err != nil {
		t.Fatal(err)
	}
	page, err := s.List(ctx, runOwner, nil, 10)
	if err != nil || len(page) != 2 || page[0].ID != second.ID || page[0].Status != StatusSucceeded {
		t.Errorf("list: %+v %v", page, err)
	}
	if err := s.DeleteChunks(ctx, second.ID); err != nil {
		t.Fatal(err)
	}

	idx, err := chunks.Indexes().ListSpecifications(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ttl := false
	for _, i := range idx {
		if i.Name == "ttl_expires_at" && i.ExpireAfterSeconds != nil && *i.ExpireAfterSeconds == 0 {
			ttl = true
		}
	}
	if !ttl {
		t.Error("no TTL index on expires_at")
	}
}

// exportID returns a new export ID: the API's login cannot delete exports, so
// every run uses its own.
func exportID(t *testing.T) string {
	t.Helper()
	id, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	return "c7" + id[2:]
}
