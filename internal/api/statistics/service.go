package statistics

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/singleflight"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// Windows are the supported windows.
var Windows = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

// Repository is the data access the service needs.
type Repository interface {
	Counts(ctx context.Context, since time.Time) ([]Count, error)
}

// CacheMetrics counts cache hits and misses.
type CacheMetrics interface {
	WithLabelValues(lvs ...string) prometheus.Counter
}

// Service computes per-country statistics. Each window's result is reused for
// ttl; when it expires, concurrent requests share one query (singleflight)
// instead of all hitting the database at once.
type Service struct {
	repo    Repository
	ttl     time.Duration
	timeout time.Duration
	metrics CacheMetrics
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]cached
	group singleflight.Group
}

type cached struct {
	stats   CountryStatistics
	expires time.Time
}

// NewService returns the service; timeout bounds a shared query.
func NewService(repo Repository, ttl, timeout time.Duration, metrics CacheMetrics) *Service {
	return &Service{repo: repo, ttl: ttl, timeout: timeout, metrics: metrics, now: time.Now, cache: map[string]cached{}}
}

// TTL is how long results are reused.
func (s *Service) TTL() time.Duration { return s.ttl }

// Countries returns the per-country statistics of a window.
func (s *Service) Countries(ctx context.Context, window string) (CountryStatistics, error) {
	d, ok := Windows[window]
	if !ok {
		return CountryStatistics{}, shared.Invalid(shared.TypeInvalidParameter, "Invalid parameter", "window: unsupported value")
	}
	s.mu.Lock()
	c, ok := s.cache[window]
	s.mu.Unlock()
	if ok && s.now().Before(c.expires) {
		s.metrics.WithLabelValues("hit").Inc()
		return c.stats, nil
	}
	v, err, _ := s.group.Do(window, func() (any, error) {
		s.metrics.WithLabelValues("miss").Inc()
		// Detached from the first caller, so its cancellation does not fail the
		// others waiting for the same result.
		qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.timeout)
		defer cancel()
		now := s.now().UTC()
		counts, err := s.repo.Counts(qctx, now.Add(-d))
		if err != nil {
			return nil, err
		}
		stats := CountryStatistics{Window: window, GeneratedAt: now, Countries: aggregate(counts)}
		s.mu.Lock()
		s.cache[window] = cached{stats: stats, expires: now.Add(s.ttl)}
		s.mu.Unlock()
		return stats, nil
	})
	if err != nil {
		return CountryStatistics{}, err
	}
	return v.(CountryStatistics), nil //nolint:forcetypeassert // the function above returns this type
}

func aggregate(counts []Count) []Country {
	by := map[string]*Country{}
	for _, c := range counts {
		x := by[c.Country]
		if x == nil {
			x = &Country{Country: c.Country, ByKind: map[string]int32{}}
			by[c.Country] = x
		}
		x.Started += c.Started
		x.Open += c.Open
		x.ByKind[c.Kind] += c.Started
	}
	out := make([]Country, 0, len(by))
	for _, x := range by {
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b Country) int {
		if a.Started != b.Started {
			return int(b.Started - a.Started)
		}
		return strings.Compare(a.Country, b.Country)
	})
	return out
}
