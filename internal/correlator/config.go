// Package correlator turns prefix-level anomalies into incidents: a network losing
// visibility of a large share of its prefixes, or another network announcing its
// prefixes. Incidents are stored in PostgreSQL with plain-language reports that
// describe what BGP shows and never state a cause.
package correlator

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
)

// Rules are the incident rules' parameters.
type Rules struct {
	Share         float64       // INCIDENT_SHARE: share of a network's prefixes lost at once...
	MinPrefixes   int           // INCIDENT_MIN_PREFIXES: ...and at least this many prefixes
	LargePrefixes int           // LARGE_MIN_PREFIXES: or at least this many prefixes...
	LargeShare    float64       // LARGE_SHARE: ...and this share (big networks)
	QuietPeriod   time.Duration // QUIET_PERIOD: an incident closes this long after its last prefix recovered
	SizeMaxAge    time.Duration // SIZE_MAX_AGE: network sizes from older snapshots are ignored

	CountryMinNetworks int           // COUNTRY_MIN_NETWORKS: networks of one country...
	CountryWindow      time.Duration // COUNTRY_WINDOW: ...whose incidents start within this time...
	CountryShare       float64       // COUNTRY_SHARE: ...and together hold this share of the country's prefixes
}

// Config holds the correlator settings, read from environment variables.
type Config struct {
	KafkaBrokers    []string      // KAFKA_BROKERS
	AnomalyTopic    string        // ANOMALY_TOPIC
	SizesTopic      string        // SIZES_TOPIC
	ConsumerGroup   string        // CONSUMER_GROUP
	PostgresURL     string        // POSTGRES_URL: writes incidents, reads reference data
	RefdataRefresh  time.Duration // REFDATA_REFRESH
	MongoURL        string        // MONGO_URL: evidence database, e.g. mongodb://user:pass@mongo:27017/evidence?authSource=evidence
	Retention       time.Duration // EVIDENCE_RETENTION: evidence documents expire this long after the incident closed
	Rules           Rules
	HTTPAddr        string        // HTTP_ADDR
	LogLevel        slog.Level    // LOG_LEVEL
	ShutdownTimeout time.Duration // SHUTDOWN_TIMEOUT
	Replay          bool          // REPLAY: replay mode; every topic, group and database must be a replay one
}

// DefaultRules are the incident rules' defaults; the validation tests run against
// these values.
var DefaultRules = Rules{
	Share: 0.5, MinPrefixes: 3, LargePrefixes: 30, LargeShare: 0.1, QuietPeriod: 15 * time.Minute, SizeMaxAge: 24 * time.Hour,
	CountryMinNetworks: 3, CountryWindow: 30 * time.Minute, CountryShare: 0.1,
}

// LoadConfig reads the configuration from the environment and validates it.
func LoadConfig() (Config, error) {
	l := platform.NewEnvLoader()
	cfg := Config{
		KafkaBrokers:   platform.Lookup(l, "KAFKA_BROKERS", []string{"localhost:9094"}, platform.List),
		AnomalyTopic:   platform.Lookup(l, "ANOMALY_TOPIC", "routing.anomalies", platform.String),
		SizesTopic:     platform.Lookup(l, "SIZES_TOPIC", "routing.network-sizes", platform.String),
		ConsumerGroup:  platform.Lookup(l, "CONSUMER_GROUP", "correlator", platform.String),
		PostgresURL:    platform.Lookup(l, "POSTGRES_URL", "", platform.String),
		RefdataRefresh: platform.Lookup(l, "REFDATA_REFRESH", 5*time.Minute, platform.Duration),
		MongoURL:       platform.Lookup(l, "MONGO_URL", "", platform.String),
		Retention:      platform.Lookup(l, "EVIDENCE_RETENTION", 365*24*time.Hour, platform.Duration),
		Rules: Rules{
			Share:         platform.Lookup(l, "INCIDENT_SHARE", DefaultRules.Share, platform.Float),
			MinPrefixes:   platform.Lookup(l, "INCIDENT_MIN_PREFIXES", DefaultRules.MinPrefixes, platform.Int),
			LargePrefixes: platform.Lookup(l, "LARGE_MIN_PREFIXES", DefaultRules.LargePrefixes, platform.Int),
			LargeShare:    platform.Lookup(l, "LARGE_SHARE", DefaultRules.LargeShare, platform.Float),
			QuietPeriod:   platform.Lookup(l, "QUIET_PERIOD", DefaultRules.QuietPeriod, platform.Duration),
			SizeMaxAge:    platform.Lookup(l, "SIZE_MAX_AGE", DefaultRules.SizeMaxAge, platform.Duration),

			CountryMinNetworks: platform.Lookup(l, "COUNTRY_MIN_NETWORKS", DefaultRules.CountryMinNetworks, platform.Int),
			CountryWindow:      platform.Lookup(l, "COUNTRY_WINDOW", DefaultRules.CountryWindow, platform.Duration),
			CountryShare:       platform.Lookup(l, "COUNTRY_SHARE", DefaultRules.CountryShare, platform.Float),
		},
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
		"ANOMALY_TOPIC": c.AnomalyTopic, "SIZES_TOPIC": c.SizesTopic,
		"CONSUMER_GROUP": c.ConsumerGroup, "POSTGRES_URL": c.PostgresURL, "MONGO_URL": c.MongoURL,
	} {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s must not be empty", name))
		}
	}
	r := c.Rules
	if r.Share <= 0 || r.Share > 1 || r.LargeShare <= 0 || r.LargeShare > 1 {
		errs = append(errs, errors.New("INCIDENT_SHARE and LARGE_SHARE must be in (0, 1]"))
	}
	if r.MinPrefixes < 1 || r.LargePrefixes < 1 {
		errs = append(errs, errors.New("INCIDENT_MIN_PREFIXES and LARGE_MIN_PREFIXES must be positive"))
	}
	if r.QuietPeriod <= 0 || r.SizeMaxAge <= 0 || c.RefdataRefresh <= 0 || c.ShutdownTimeout <= 0 || c.Retention <= 0 {
		errs = append(errs, errors.New("QUIET_PERIOD, SIZE_MAX_AGE, REFDATA_REFRESH, SHUTDOWN_TIMEOUT and EVIDENCE_RETENTION must be positive"))
	}
	if r.CountryMinNetworks < 2 || r.CountryWindow <= 0 || r.CountryShare <= 0 || r.CountryShare > 1 {
		errs = append(errs, errors.New("COUNTRY_MIN_NETWORKS must be at least 2, COUNTRY_WINDOW positive and COUNTRY_SHARE in (0, 1]"))
	}
	if c.Replay {
		errs = append(errs, platform.CheckReplayNames(map[string]string{
			"ANOMALY_TOPIC": c.AnomalyTopic, "SIZES_TOPIC": c.SizesTopic, "CONSUMER_GROUP": c.ConsumerGroup,
			"POSTGRES_URL": c.PostgresURL, "MONGO_URL": c.MongoURL,
		}))
	}
	return errors.Join(errs...)
}
