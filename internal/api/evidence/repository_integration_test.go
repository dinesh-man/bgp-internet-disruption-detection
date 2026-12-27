//go:build integration

package evidence

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	evidencedoc "github.com/dinesh-man/bgp-internet-disruption-detection/internal/evidence"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
)

// TestStore reads an evidence document (written with the correlator's user) and
// the incident's stored hash with the API's read-only logins, and checks those
// logins cannot write.
func TestStore(t *testing.T) {
	pgW, pgR := os.Getenv("POSTGRES_TEST_CORRELATOR_URL"), os.Getenv("POSTGRES_TEST_API_URL")
	mW, mR := os.Getenv("MONGO_TEST_URL"), os.Getenv("MONGO_TEST_API_URL")
	if pgW == "" || pgR == "" || mW == "" || mR == "" {
		t.Skip("test database URLs not set; run inside the dev container with the compose stack up")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	writer, err := postgres.Connect(ctx, pgW, "api-test-writer", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader, err := postgres.Connect(ctx, pgR, "api-test", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	mongoW, err := mongo.Connect(options.Client().ApplyURI(mW))
	if err != nil {
		t.Fatal(err)
	}
	defer mongoW.Disconnect(context.Background()) //nolint:errcheck // test cleanup
	mongoR, err := mongo.Connect(options.Client().ApplyURI(mR))
	if err != nil {
		t.Fatal(err)
	}
	defer mongoR.Disconnect(context.Background()) //nolint:errcheck // test cleanup

	id, bare := "b2"+strings.Repeat("a", 30), "b2"+strings.Repeat("b", 30)
	coll := mongoW.Database("evidence_test").Collection("incidents")
	cleanup := func() {
		_, _ = writer.Exec(context.Background(), `DELETE FROM incidents.incidents WHERE id LIKE 'b2%'`)
		_, _ = coll.DeleteMany(context.Background(), bson.D{{Key: "_id", Value: bson.D{{Key: "$regex", Value: "^b2"}}}})
	}
	cleanup()
	defer cleanup() // before the connections close

	now := time.Now().UTC().Truncate(time.Millisecond)
	doc := evidencedoc.Document{ID: id, Kind: "visibility_loss", Status: "open", StartedAt: now, Summary: "s", UpdatedAt: now,
		Network: &evidencedoc.NetworkInfo{ASN: 64900, Name: "NET"}}
	doc.ContentHash = evidencedoc.ContentHash(doc)
	if _, err := coll.InsertOne(ctx, doc); err != nil {
		t.Fatal(err)
	}
	if _, err := coll.UpdateByID(ctx, id, bson.D{{Key: "$set", Value: bson.D{{Key: "timeline", Value: []evidencedoc.TimelineEntry{{At: now, Event: "opened"}}}}}}); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		id   string
		hash any
	}{{id, doc.ContentHash}, {bare, nil}} {
		if _, err := writer.Exec(ctx, `INSERT INTO incidents.incidents (id, kind, status, asn, started_at, affected_prefixes, current_prefixes,
			peak_prefixes, summary, evidence_hash) VALUES ($1, 'visibility_loss', 'open', 64900, $2, 1, 1, 1, 's', $3)`, x.id, now, x.hash); err != nil {
			t.Fatal(err)
		}
	}

	store := NewStore(mongoR.Database("evidence_test").Collection("incidents"), reader)
	got, err := store.Document(ctx, id)
	if err != nil || got.ContentHash != doc.ContentHash || len(got.Timeline) != 1 || evidencedoc.ContentHash(got.Document) != doc.ContentHash {
		t.Fatalf("document read back: %+v %v", got, err)
	}
	if _, err := store.Document(ctx, bare); err != shared.ErrNotFound { //nolint:errorlint // sentinel returned as is
		t.Fatalf("missing document: %v", err)
	}
	if h, err := store.IncidentHash(ctx, id); err != nil || h != doc.ContentHash {
		t.Fatalf("incident hash: %q %v", h, err)
	}
	if h, err := store.IncidentHash(ctx, bare); err != nil || h != "" {
		t.Fatalf("incident without a hash: %q %v", h, err)
	}
	if _, err := store.IncidentHash(ctx, "b2"+strings.Repeat("c", 30)); err != shared.ErrNotFound { //nolint:errorlint // sentinel returned as is
		t.Fatalf("missing incident: %v", err)
	}
	if _, err := mongoR.Database("evidence_test").Collection("incidents").DeleteOne(ctx, bson.D{{Key: "_id", Value: id}}); err == nil ||
		!strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("the api user could delete evidence: %v", err)
	}
}
