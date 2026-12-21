// Package refdata downloads reference data — the country each address block is
// registered to and the name of each network — and loads it into PostgreSQL.
package refdata

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
)

// Config holds the refdata job settings, read from environment variables.
type Config struct {
	PostgresURL      string        // POSTGRES_URL: login that owns the refdata schema
	LogLevel         slog.Level    // LOG_LEVEL
	HTTPTimeout      time.Duration // HTTP_TIMEOUT: per download attempt
	MaxDownloadBytes int64         // MAX_DOWNLOAD_BYTES: upper bound for any single file
	MinRowRatio      float64       // MIN_ROW_RATIO: reject a load that shrinks a table below this share of the current rows
}

// LoadConfig reads the configuration from the environment and validates it.
func LoadConfig() (Config, error) {
	l := platform.NewEnvLoader()
	cfg := Config{
		PostgresURL:      platform.Lookup(l, "POSTGRES_URL", "", platform.String),
		LogLevel:         platform.Lookup(l, "LOG_LEVEL", slog.LevelInfo, platform.LogLevel),
		HTTPTimeout:      platform.Lookup(l, "HTTP_TIMEOUT", 3*time.Minute, platform.Duration),
		MaxDownloadBytes: platform.Lookup(l, "MAX_DOWNLOAD_BYTES", int64(128<<20), platform.Int64),
		MinRowRatio:      platform.Lookup(l, "MIN_ROW_RATIO", 0.9, platform.Float),
	}
	if err := l.Err(); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	return cfg, nil
}

// Validate reports every invalid setting.
func (c Config) Validate() error {
	var errs []error
	if c.PostgresURL == "" {
		errs = append(errs, errors.New("POSTGRES_URL is required"))
	}
	if c.HTTPTimeout <= 0 {
		errs = append(errs, errors.New("HTTP_TIMEOUT must be positive"))
	}
	if c.MaxDownloadBytes <= 0 {
		errs = append(errs, errors.New("MAX_DOWNLOAD_BYTES must be positive"))
	}
	if c.MinRowRatio < 0 || c.MinRowRatio > 1 {
		errs = append(errs, errors.New("MIN_ROW_RATIO must be between 0 and 1"))
	}
	return errors.Join(errs...)
}
