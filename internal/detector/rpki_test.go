package detector

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestRPKIClientWaitsForValidatorAndReusesUnchangedData(t *testing.T) {
	var ready atomic.Bool
	var fullResponses atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ready.Load() {
			// What Routinator answers during its first validation run.
			http.Error(w, "Initial validation ongoing. Please wait.", http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		fullResponses.Add(1)
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Tue, 22 Dec 2026 13:52:26 GMT")
		_, _ = io.WriteString(w, "ASN,IP Prefix,Max Length,Trust Anchor\nAS64500,203.0.112.0/22,24,apnic\n")
	}))
	defer srv.Close()

	r := &RPKI{URL: srv.URL, HTTP: srv.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics: NewMetrics(prometheus.NewRegistry())}
	ctx := context.Background()
	if err := r.load(ctx); err == nil || r.records() != nil {
		t.Fatal("records available before the validator finished its first run")
	}
	if got := r.records().validate(netip.MustParsePrefix("203.0.113.0/24"), 64500); got != rpkiUnknown {
		t.Fatalf("validation before data = %d, want unknown", got)
	}

	ready.Store(true)
	if err := r.load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := r.records().validate(netip.MustParsePrefix("203.0.113.0/24"), 64500); got != rpkiValid {
		t.Fatalf("validate = %d, want valid", got)
	}
	if err := r.load(ctx); err != nil || fullResponses.Load() != 1 || r.records() == nil {
		t.Fatalf("unchanged data downloaded again (%d full responses, err %v)", fullResponses.Load(), err)
	}
}
