// Package ingestor streams BGP messages from RIPE RIS Live into Kafka, unchanged.
package ingestor

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
)

// Config holds the ingestor settings, read from environment variables.
type Config struct {
	RISURL          string        // RIS_URL
	RISClient       string        // RIS_CLIENT: identifies this application to RIPE
	KafkaBrokers    []string      // KAFKA_BROKERS: comma-separated host:port list
	KafkaTopic      string        // KAFKA_TOPIC
	HTTPAddr        string        // HTTP_ADDR: health and metrics endpoint
	LogLevel        slog.Level    // LOG_LEVEL
	StallTimeout    time.Duration // STALL_TIMEOUT: reconnect if no message arrives for this long
	ShutdownTimeout time.Duration // SHUTDOWN_TIMEOUT: maximum time to flush Kafka on exit
}

// LoadConfig reads the configuration from the environment and validates it.
func LoadConfig() (Config, error) {
	l := platform.NewEnvLoader()
	cfg := Config{
		RISURL:          platform.Lookup(l, "RIS_URL", "wss://ris-live.ripe.net/v1/ws/", platform.String),
		RISClient:       platform.Lookup(l, "RIS_CLIENT", "bgp-internet-disruption-detection", platform.String),
		KafkaBrokers:    platform.Lookup(l, "KAFKA_BROKERS", []string{"localhost:9094"}, platform.List),
		KafkaTopic:      platform.Lookup(l, "KAFKA_TOPIC", "routing.raw", platform.String),
		HTTPAddr:        platform.Lookup(l, "HTTP_ADDR", ":8080", platform.String),
		LogLevel:        platform.Lookup(l, "LOG_LEVEL", slog.LevelInfo, platform.LogLevel),
		StallTimeout:    platform.Lookup(l, "STALL_TIMEOUT", 60*time.Second, platform.Duration),
		ShutdownTimeout: platform.Lookup(l, "SHUTDOWN_TIMEOUT", 10*time.Second, platform.Duration),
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
	if u, err := url.Parse(c.RISURL); err != nil || (u.Scheme != "wss" && u.Scheme != "ws") || u.Host == "" {
		errs = append(errs, fmt.Errorf("RIS_URL must be a ws:// or wss:// URL, got %q", c.RISURL))
	}
	if c.RISClient == "" {
		errs = append(errs, errors.New("RIS_CLIENT must not be empty"))
	}
	if len(c.KafkaBrokers) == 0 {
		errs = append(errs, errors.New("KAFKA_BROKERS must not be empty"))
	}
	if c.KafkaTopic == "" {
		errs = append(errs, errors.New("KAFKA_TOPIC must not be empty"))
	}
	if c.StallTimeout <= 0 {
		errs = append(errs, errors.New("STALL_TIMEOUT must be positive"))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("SHUTDOWN_TIMEOUT must be positive"))
	}
	return errors.Join(errs...)
}

// subscribeURL returns RIS_URL with the client identifier RIPE asks every
// application to send.
func (c Config) subscribeURL() string {
	u, err := url.Parse(c.RISURL)
	if err != nil {
		return c.RISURL
	}
	q := u.Query()
	q.Set("client", c.RISClient)
	u.RawQuery = q.Encode()
	return u.String()
}
