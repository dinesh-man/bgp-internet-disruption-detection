package platform

import (
	"strings"
	"testing"
)

func TestCheckReplayNames(t *testing.T) {
	ok := map[string]string{
		"INPUT_TOPIC":    "replay.raw",
		"CONSUMER_GROUP": "normalizer-replay",
		"POSTGRES_URL":   "postgres://u:secret@postgres:5432/bgp_replay?sslmode=disable",
		"MONGO_URL":      "mongodb://u:secret@mongo:27017/evidence_replay?authSource=evidence",
	}
	if err := CheckReplayNames(ok); err != nil {
		t.Fatalf("replay names rejected: %v", err)
	}
	bad := map[string]string{
		"INPUT_TOPIC":  "routing.raw",
		"POSTGRES_URL": "postgres://u:secret@postgres:5432/bgp?sslmode=disable",
		// A host or password containing "replay" must not pass: only the database name counts.
		"MONGO_URL": "mongodb://replay:replay@replay-host:27017/evidence",
	}
	err := CheckReplayNames(bad)
	if err == nil {
		t.Fatal("live names accepted in replay mode")
	}
	for _, setting := range []string{"INPUT_TOPIC", "POSTGRES_URL", "MONGO_URL"} {
		if !strings.Contains(err.Error(), setting) {
			t.Errorf("error does not mention %s: %v", setting, err)
		}
	}
	if strings.Contains(err.Error(), "secret") {
		t.Errorf("error leaks a password: %v", err)
	}
}
