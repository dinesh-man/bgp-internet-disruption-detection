package platform

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthEndpoints(t *testing.T) {
	ready := false
	checks := map[string]ReadinessCheck{
		"source": func(context.Context) error {
			if !ready {
				return errors.New("not connected")
			}
			return nil
		},
	}
	srv := NewHealthServer(":0", NewRegistry(), checks, slog.New(slog.NewTextHandler(io.Discard, nil)))

	tests := []struct {
		name  string
		path  string
		ready bool
		want  int
	}{
		{"liveness always ok", "/livez", false, http.StatusOK},
		{"not ready", "/readyz", false, http.StatusServiceUnavailable},
		{"ready", "/readyz", true, http.StatusOK},
		{"metrics", "/metrics", false, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ready = tt.ready
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, tt.path, nil))
			if rec.Code != tt.want {
				t.Fatalf("GET %s = %d, want %d", tt.path, rec.Code, tt.want)
			}
		})
	}
}

func TestLogLevel(t *testing.T) {
	for _, s := range []string{"debug", "INFO", "Warn", "error"} {
		if _, err := LogLevel(s); err != nil {
			t.Errorf("LogLevel(%q) error: %v", s, err)
		}
	}
	if _, err := LogLevel("verbose"); err == nil {
		t.Error("LogLevel(verbose) expected error")
	}
}
