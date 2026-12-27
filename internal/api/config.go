package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
)

// Config holds the API settings, read from environment variables.
type Config struct {
	PostgresURL     string        // POSTGRES_URL: read-only login on the incidents
	MongoURL        string        // MONGO_URL: read-only user on the evidence database
	ListenAddr      string        // LISTEN_ADDR: the public API
	HTTPAddr        string        // HTTP_ADDR: health and metrics, never exposed publicly
	PublicBaseURL   string        // PUBLIC_BASE_URL: absolute base for Link headers, e.g. https://api.example.org
	CORSOrigins     []string      // CORS_ORIGINS: origins allowed to call the API from a browser; "*" for any
	RequestTimeout  time.Duration // REQUEST_TIMEOUT: per-request deadline for database work
	StatsTTL        time.Duration // STATS_TTL: how long country statistics are reused
	OIDCIssuer      string        // OIDC_ISSUER: token issuer (Keycloak realm URL); required once an operation is protected
	OIDCAudience    string        // OIDC_AUDIENCE: the audience tokens must be issued for
	OIDCDiscovery   string        // OIDC_DISCOVERY_URL: where the API reaches the issuer, if not at OIDC_ISSUER
	LogLevel        slog.Level    // LOG_LEVEL
	ShutdownTimeout time.Duration // SHUTDOWN_TIMEOUT

	ExportsDatabase  string        // EXPORTS_DATABASE: MongoDB database of export results (same user as MONGO_URL)
	ExportTTL        time.Duration // EXPORT_TTL: how long a result can be downloaded
	ExportMaxRange   time.Duration // EXPORT_MAX_RANGE: longest time range of one export
	ExportMaxPending int           // EXPORT_MAX_PENDING: queued or running exports per caller
	ExportWorkers    int           // EXPORT_WORKERS: exports built at once by one API process
	ExportLease      time.Duration // EXPORT_LEASE: a running export not renewed for this long is claimed again
}

// LoadConfig reads the configuration from the environment and validates it.
func LoadConfig() (Config, error) {
	l := platform.NewEnvLoader()
	cfg := Config{
		PostgresURL:     platform.Lookup(l, "POSTGRES_URL", "", platform.String),
		MongoURL:        platform.Lookup(l, "MONGO_URL", "", platform.String),
		ListenAddr:      platform.Lookup(l, "LISTEN_ADDR", ":8000", platform.String),
		HTTPAddr:        platform.Lookup(l, "HTTP_ADDR", ":8080", platform.String),
		PublicBaseURL:   platform.Lookup(l, "PUBLIC_BASE_URL", "http://localhost:8000", platform.String),
		CORSOrigins:     platform.Lookup(l, "CORS_ORIGINS", []string{"*"}, platform.List),
		RequestTimeout:  platform.Lookup(l, "REQUEST_TIMEOUT", 5*time.Second, platform.Duration),
		StatsTTL:        platform.Lookup(l, "STATS_TTL", 30*time.Second, platform.Duration),
		OIDCIssuer:      platform.Lookup(l, "OIDC_ISSUER", "", platform.String),
		OIDCAudience:    platform.Lookup(l, "OIDC_AUDIENCE", "", platform.String),
		OIDCDiscovery:   platform.Lookup(l, "OIDC_DISCOVERY_URL", "", platform.String),
		LogLevel:        platform.Lookup(l, "LOG_LEVEL", slog.LevelInfo, platform.LogLevel),
		ShutdownTimeout: platform.Lookup(l, "SHUTDOWN_TIMEOUT", 15*time.Second, platform.Duration),

		ExportsDatabase:  platform.Lookup(l, "EXPORTS_DATABASE", "exports", platform.String),
		ExportTTL:        platform.Lookup(l, "EXPORT_TTL", 7*24*time.Hour, platform.Duration),
		ExportMaxRange:   platform.Lookup(l, "EXPORT_MAX_RANGE", 366*24*time.Hour, platform.Duration),
		ExportMaxPending: platform.Lookup(l, "EXPORT_MAX_PENDING", 3, platform.Int),
		ExportWorkers:    platform.Lookup(l, "EXPORT_WORKERS", 2, platform.Int),
		ExportLease:      platform.Lookup(l, "EXPORT_LEASE", 2*time.Minute, platform.Duration),
	}
	if err := l.Err(); err != nil {
		return Config{}, err
	}
	var errs []error
	if cfg.PostgresURL == "" {
		errs = append(errs, errors.New("POSTGRES_URL is required"))
	}
	if cfg.MongoURL == "" {
		errs = append(errs, errors.New("MONGO_URL is required"))
	}
	if u, err := url.Parse(cfg.PublicBaseURL); err != nil || u.Scheme == "" || u.Host == "" {
		errs = append(errs, fmt.Errorf("PUBLIC_BASE_URL must be an absolute URL, got %q", cfg.PublicBaseURL))
	}
	if (cfg.OIDCIssuer == "") != (cfg.OIDCAudience == "") {
		errs = append(errs, errors.New("OIDC_ISSUER and OIDC_AUDIENCE must be set together"))
	}
	if cfg.RequestTimeout <= 0 || cfg.StatsTTL <= 0 {
		errs = append(errs, errors.New("REQUEST_TIMEOUT and STATS_TTL must be positive"))
	}
	if cfg.ExportTTL <= 0 || cfg.ExportMaxRange <= 0 || cfg.ExportLease < 3*time.Second || cfg.ExportMaxPending < 1 || cfg.ExportWorkers < 1 {
		errs = append(errs, errors.New("EXPORT_TTL and EXPORT_MAX_RANGE must be positive, EXPORT_LEASE at least 3s, EXPORT_MAX_PENDING and EXPORT_WORKERS at least 1"))
	}
	return cfg, errors.Join(errs...)
}
