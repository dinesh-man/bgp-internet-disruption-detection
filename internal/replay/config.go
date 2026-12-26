// Package replay plays RIPE RIS archive update files into an isolated copy of
// the pipeline, so historical events can be re-run through the same normalizer,
// detector and correlator code that processes the live feed.
package replay

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
)

// Config holds the replay job's settings, read from environment variables.
type Config struct {
	KafkaBrokers []string      // KAFKA_BROKERS
	Topic        string        // REPLAY_TOPIC: must be a replay topic (replay.*)
	Collectors   []string      // COLLECTORS
	From         time.Time     // FROM: start of the window (the snapshot time), RFC 3339
	Until        time.Time     // UNTIL: end of the window, RFC 3339
	BaseURL      string        // ARCHIVE_BASE_URL
	CacheDir     string        // CACHE_DIR: downloaded update files
	Workers      int           // DOWNLOAD_WORKERS
	LagGroup     string        // LAG_GROUP: consumer group of the replay normalizer, used for backpressure
	MaxLag       int64         // MAX_LAG: pause publishing while that group is this many records behind
	LogLevel     slog.Level    // LOG_LEVEL
	Timeout      time.Duration // SHUTDOWN_TIMEOUT
}

// LoadConfig reads the configuration from the environment and validates it.
func LoadConfig() (Config, error) {
	l := platform.NewEnvLoader()
	cfg := Config{
		KafkaBrokers: platform.Lookup(l, "KAFKA_BROKERS", []string{"localhost:9094"}, platform.List),
		Topic:        platform.Lookup(l, "REPLAY_TOPIC", "replay.raw", platform.String),
		Collectors:   platform.Lookup(l, "COLLECTORS", []string{}, platform.List),
		From:         platform.Lookup(l, "FROM", time.Time{}, platform.Time),
		Until:        platform.Lookup(l, "UNTIL", time.Time{}, platform.Time),
		BaseURL:      platform.Lookup(l, "ARCHIVE_BASE_URL", ris.BaseURL, platform.String),
		CacheDir:     platform.Lookup(l, "CACHE_DIR", "/var/cache/app/updates", platform.String),
		Workers:      platform.Lookup(l, "DOWNLOAD_WORKERS", 4, platform.Int),
		LagGroup:     platform.Lookup(l, "LAG_GROUP", "normalizer-replay", platform.String),
		MaxLag:       platform.Lookup(l, "MAX_LAG", int64(2_000_000), platform.Int64),
		LogLevel:     platform.Lookup(l, "LOG_LEVEL", slog.LevelInfo, platform.LogLevel),
		Timeout:      platform.Lookup(l, "SHUTDOWN_TIMEOUT", 30*time.Second, platform.Duration),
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
	if len(c.KafkaBrokers) == 0 || len(c.Collectors) == 0 {
		errs = append(errs, errors.New("KAFKA_BROKERS and COLLECTORS must not be empty"))
	}
	if err := platform.RequireReplayName("REPLAY_TOPIC", c.Topic); err != nil {
		errs = append(errs, err)
	}
	if c.From.IsZero() || !c.Until.After(c.From) {
		errs = append(errs, errors.New("FROM and UNTIL must be set, with UNTIL after FROM"))
	}
	if c.MaxLag < 1 {
		errs = append(errs, errors.New("MAX_LAG must be positive"))
	}
	if c.Workers < 1 || c.CacheDir == "" || c.BaseURL == "" {
		errs = append(errs, errors.New("DOWNLOAD_WORKERS must be positive; CACHE_DIR and ARCHIVE_BASE_URL must not be empty"))
	}
	return errors.Join(errs...)
}
