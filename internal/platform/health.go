package platform

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// ReadinessCheck reports whether a dependency is ready; a nil error means ready.
type ReadinessCheck func(ctx context.Context) error

// HealthServer serves /livez, /readyz and /metrics.
type HealthServer struct {
	server          *http.Server
	shutdownTimeout time.Duration
	log             *slog.Logger
}

// NewHealthServer builds the operational HTTP server. Liveness only confirms the
// process is serving; readiness runs every named check.
func NewHealthServer(addr string, reg *prometheus.Registry, checks map[string]ReadinessCheck, log *slog.Logger) *HealthServer {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		for name, check := range checks {
			if err := check(ctx); err != nil {
				http.Error(w, fmt.Sprintf("%s: not ready", name), http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))

	return &HealthServer{
		server: &http.Server{
			Addr:              addr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 << 10,
		},
		shutdownTimeout: 5 * time.Second,
		log:             log,
	}
}

// Run serves until ctx is cancelled, then shuts down gracefully.
func (s *HealthServer) Run(ctx context.Context) error {
	errc := make(chan error, 1)
	go func() {
		s.log.Info("health server listening", "addr", s.server.Addr)
		errc <- s.server.ListenAndServe()
	}()

	select {
	case err := <-errc:
		return fmt.Errorf("health server: %w", err)
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.shutdownTimeout)
	defer cancel()
	if err := s.server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("health server shutdown: %w", err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("health server: %w", err)
	}
	return nil
}

// Handler exposes the router for tests.
func (s *HealthServer) Handler() http.Handler { return s.server.Handler }
