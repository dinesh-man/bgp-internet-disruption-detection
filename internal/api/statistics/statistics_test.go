package statistics

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

type fakeRepo struct {
	calls atomic.Int32
	delay time.Duration
}

func (f *fakeRepo) Counts(context.Context, time.Time) ([]Count, error) {
	f.calls.Add(1)
	time.Sleep(f.delay)
	return []Count{{"EG", "visibility_loss", 3, 1}, {"EG", "country_visibility_loss", 1, 1}, {"TD", "visibility_loss", 8, 0}}, nil
}

func newTestService(repo Repository) (*Service, *prometheus.CounterVec) {
	m := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "x"}, []string{"result"})
	return NewService(repo, time.Minute, time.Second, m), m
}

func TestCachedAndSharedQueries(t *testing.T) {
	repo := &fakeRepo{delay: 50 * time.Millisecond}
	svc, m := newTestService(repo)
	var wg sync.WaitGroup
	for range 20 { // concurrent requests for an empty cache share one query
		wg.Go(func() {
			if _, err := svc.Countries(context.Background(), "7d"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	s, _ := svc.Countries(context.Background(), "7d")
	if n := repo.calls.Load(); n != 1 {
		t.Fatalf("%d queries for 21 requests; want 1", n)
	}
	if testutil.ToFloat64(m.WithLabelValues("hit")) < 1 {
		t.Error("cache hits not counted")
	}
	if len(s.Countries) != 2 || s.Countries[0].Country != "TD" || s.Countries[1].Started != 4 || s.Countries[1].ByKind["country_visibility_loss"] != 1 {
		t.Fatalf("aggregation: %+v", s.Countries)
	}
	svc.now = func() time.Time { return time.Now().Add(2 * time.Minute) } // the cached result expired
	if _, _ = svc.Countries(context.Background(), "7d"); repo.calls.Load() != 2 {
		t.Error("an expired result was reused")
	}
	if _, err := svc.Countries(context.Background(), "1y"); !errors.Is(err, shared.ErrInvalid) {
		t.Errorf("unknown window: %v", err)
	}
}

func TestHandler(t *testing.T) {
	svc, _ := newTestService(&fakeRepo{})
	w := httptest.NewRecorder()
	NewHandler(svc, slog.New(slog.NewTextHandler(io.Discard, nil))).GetCountryStatistics(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/statistics/countries", nil))
	var body contract.CountryStatistics
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 || body.Window != "24h" ||
		w.Header().Get("Cache-Control") != "public, max-age=60" || w.Header().Get("ETag") == "" {
		t.Fatalf("%d %s %v", w.Code, w.Body, w.Header())
	}
}
