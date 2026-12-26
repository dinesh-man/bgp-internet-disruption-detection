// Package normalizer turns raw RIS Live messages into typed, enriched routing
// events: one record per prefix, labelled with the origin network and the country
// the prefix is registered to.
package normalizer

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
)

// Config holds the normalizer settings, read from environment variables.
type Config struct {
	KafkaBrokers    []string      // KAFKA_BROKERS
	InputTopic      string        // INPUT_TOPIC
	OutputTopic     string        // OUTPUT_TOPIC
	DLQTopic        string        // DLQ_TOPIC
	ConsumerGroup   string        // CONSUMER_GROUP
	PostgresURL     string        // POSTGRES_URL: read-only login for reference data
	RefdataRefresh  time.Duration // REFDATA_REFRESH: how often to check for newly loaded reference data
	HTTPAddr        string        // HTTP_ADDR
	LogLevel        slog.Level    // LOG_LEVEL
	ShutdownTimeout time.Duration // SHUTDOWN_TIMEOUT
	Replay          bool          // REPLAY: replay mode; every topic, group and database must be a replay one
}

// LoadConfig reads the configuration from the environment and validates it.
func LoadConfig() (Config, error) {
	l := platform.NewEnvLoader()
	cfg := Config{
		KafkaBrokers:    platform.Lookup(l, "KAFKA_BROKERS", []string{"localhost:9094"}, platform.List),
		InputTopic:      platform.Lookup(l, "INPUT_TOPIC", "routing.raw", platform.String),
		OutputTopic:     platform.Lookup(l, "OUTPUT_TOPIC", "routing.normalized", platform.String),
		DLQTopic:        platform.Lookup(l, "DLQ_TOPIC", "routing.dlq", platform.String),
		ConsumerGroup:   platform.Lookup(l, "CONSUMER_GROUP", "normalizer", platform.String),
		PostgresURL:     platform.Lookup(l, "POSTGRES_URL", "", platform.String),
		RefdataRefresh:  platform.Lookup(l, "REFDATA_REFRESH", 5*time.Minute, platform.Duration),
		HTTPAddr:        platform.Lookup(l, "HTTP_ADDR", ":8080", platform.String),
		LogLevel:        platform.Lookup(l, "LOG_LEVEL", slog.LevelInfo, platform.LogLevel),
		ShutdownTimeout: platform.Lookup(l, "SHUTDOWN_TIMEOUT", 10*time.Second, platform.Duration),
		Replay:          platform.Lookup(l, "REPLAY", false, platform.Bool),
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
	if len(c.KafkaBrokers) == 0 {
		errs = append(errs, errors.New("KAFKA_BROKERS must not be empty"))
	}
	for name, v := range map[string]string{
		"INPUT_TOPIC": c.InputTopic, "OUTPUT_TOPIC": c.OutputTopic, "DLQ_TOPIC": c.DLQTopic,
		"CONSUMER_GROUP": c.ConsumerGroup, "POSTGRES_URL": c.PostgresURL,
	} {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s must not be empty", name))
		}
	}
	if c.RefdataRefresh <= 0 {
		errs = append(errs, errors.New("REFDATA_REFRESH must be positive"))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("SHUTDOWN_TIMEOUT must be positive"))
	}
	if c.Replay {
		errs = append(errs, platform.CheckReplayNames(map[string]string{
			"INPUT_TOPIC": c.InputTopic, "OUTPUT_TOPIC": c.OutputTopic, "DLQ_TOPIC": c.DLQTopic,
			"CONSUMER_GROUP": c.ConsumerGroup, "POSTGRES_URL": c.PostgresURL,
		}))
	}
	return errors.Join(errs...)
}
