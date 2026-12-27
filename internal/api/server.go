package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// Server runs the API's HTTP server.
type Server struct {
	server          *http.Server
	shutdownTimeout time.Duration
	log             *slog.Logger
}

// NewServer returns the HTTP server for the handler.
func NewServer(cfg Config, handler http.Handler, log *slog.Logger) *Server {
	return &Server{
		server: &http.Server{
			Addr:              cfg.ListenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			// No server-wide WriteTimeout: normal routes get a per-request write
			// deadline (middleware.Deadline); streaming routes set their own per write.
			IdleTimeout:    120 * time.Second,
			MaxHeaderBytes: 32 << 10,
		},
		shutdownTimeout: cfg.ShutdownTimeout,
		log:             log,
	}
}

// Run serves until ctx is cancelled, then lets requests in flight finish.
func (s *Server) Run(ctx context.Context) error {
	errc := make(chan error, 1)
	go func() {
		s.log.Info("api listening", "addr", s.server.Addr)
		errc <- s.server.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return fmt.Errorf("api server: %w", err)
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.shutdownTimeout)
	defer cancel()
	if err := s.server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("api server shutdown: %w", err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("api server: %w", err)
	}
	return nil
}
