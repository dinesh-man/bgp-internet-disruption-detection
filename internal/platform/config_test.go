package platform

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLookup(t *testing.T) {
	l := newEnvLoaderFrom(map[string]string{
		"NAME":    " ingestor ",
		"TIMEOUT": "30s",
		"BLANK":   "   ",
		"LIST":    "a, b,,c ",
	})

	if got := Lookup(l, "NAME", "default", String); got != "ingestor" {
		t.Errorf("NAME = %q, want %q", got, "ingestor")
	}
	if got := Lookup(l, "TIMEOUT", time.Second, Duration); got != 30*time.Second {
		t.Errorf("TIMEOUT = %v, want 30s", got)
	}
	if got := Lookup(l, "BLANK", "fallback", String); got != "fallback" {
		t.Errorf("BLANK = %q, want default", got)
	}
	if got := Lookup(l, "UNSET", 7, Int); got != 7 {
		t.Errorf("UNSET = %d, want default 7", got)
	}
	if got := Lookup(l, "LIST", nil, List); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("LIST = %v, want [a b c]", got)
	}
	if err := l.Err(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLookupCollectsAllErrors(t *testing.T) {
	l := newEnvLoaderFrom(map[string]string{"A": "notaduration", "B": "notanint"})

	Lookup(l, "A", time.Second, Duration)
	Lookup(l, "B", 1, Int)

	err := l.Err()
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, key := range []string{"A:", "B:"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error %q does not mention %s", err, key)
		}
	}
}
