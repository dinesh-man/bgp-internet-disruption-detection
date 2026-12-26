// Package detector keeps a live picture of which peers can see each prefix —
// built from RIS snapshots and kept current from routing.normalized — and reports
// visibility losses as anomalies.
package detector

import (
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
)

// defaultCollectors are the RIS route collectors that publish snapshots.
var defaultCollectors = []string{
	"rrc00", "rrc01", "rrc03", "rrc04", "rrc05", "rrc06", "rrc07", "rrc10", "rrc11", "rrc12", "rrc13", "rrc14",
	"rrc15", "rrc16", "rrc18", "rrc19", "rrc20", "rrc21", "rrc22", "rrc23", "rrc24", "rrc25", "rrc26",
}

// Config holds the detector settings, read from environment variables.
type Config struct {
	KafkaBrokers       []string      // KAFKA_BROKERS
	InputTopic         string        // INPUT_TOPIC
	OutputTopic        string        // OUTPUT_TOPIC
	SizesTopic         string        // SIZES_TOPIC: log-compacted topic for per-network prefix counts
	ConsumerGroup      string        // CONSUMER_GROUP
	PostgresURL        string        // POSTGRES_URL: login with access to detector.checkpoints
	SnapshotBaseURL    string        // SNAPSHOT_BASE_URL
	Collectors         []string      // COLLECTORS
	SnapshotDir        string        // SNAPSHOT_DIR: cache for downloaded snapshots
	SnapshotCheck      time.Duration // SNAPSHOT_CHECK_INTERVAL: how often to look for a newer snapshot
	CheckpointInterval time.Duration // CHECKPOINT_INTERVAL
	BuildWorkers       int           // BUILD_WORKERS: snapshot files read in parallel
	FullTableRatio     float64       // FULL_TABLE_RATIO: share of the largest table a full-table peer must see
	Thresholds         Thresholds    // MIN_BASELINE_PEERS, LOSS_RATIO, RECOVERY_RATIO, HOLD, ORIGIN_MIN_PEERS, ORIGIN_SHARE
	RPKIURL            string        // RPKI_URL: Routinator CSV export; empty disables RPKI validation
	RPKIRefresh        time.Duration // RPKI_REFRESH
	HTTPAddr           string        // HTTP_ADDR
	LogLevel           slog.Level    // LOG_LEVEL
	ShutdownTimeout    time.Duration // SHUTDOWN_TIMEOUT
	Replay             bool          // REPLAY: replay mode; every topic, group and database must be a replay one
	SnapshotTime       time.Time     // SNAPSHOT_TIME: use the snapshot taken at this time (replays), RFC 3339; empty: the latest
	GapFill            bool          // GAP_FILL: fill the gap between a snapshot and Kafka's oldest record from RIS update files
	GapFillDir         string        // GAP_FILL_DIR: temporary download directory for those files
}

// DefaultThresholds are the detection rules' defaults; the validation tests run
// against these values.
var DefaultThresholds = Thresholds{
	MinBaselinePeers: 50, LossRatio: 0.5, RecoveryRatio: 0.8, Hold: 60 * time.Second,
	OriginMinPeers: 10, OriginShare: 0.2, NewNormalAfter: 24 * time.Hour,
}

// DefaultFullTableRatio is the share of the reference table a full-table peer sees.
const DefaultFullTableRatio = 0.9

// LoadConfig reads the configuration from the environment and validates it.
func LoadConfig() (Config, error) {
	l := platform.NewEnvLoader()
	cfg := Config{
		KafkaBrokers:       platform.Lookup(l, "KAFKA_BROKERS", []string{"localhost:9094"}, platform.List),
		InputTopic:         platform.Lookup(l, "INPUT_TOPIC", "routing.normalized", platform.String),
		OutputTopic:        platform.Lookup(l, "OUTPUT_TOPIC", "routing.anomalies", platform.String),
		SizesTopic:         platform.Lookup(l, "SIZES_TOPIC", "routing.network-sizes", platform.String),
		ConsumerGroup:      platform.Lookup(l, "CONSUMER_GROUP", "detector", platform.String),
		PostgresURL:        platform.Lookup(l, "POSTGRES_URL", "", platform.String),
		SnapshotBaseURL:    platform.Lookup(l, "SNAPSHOT_BASE_URL", "https://data.ris.ripe.net", platform.String),
		Collectors:         platform.Lookup(l, "COLLECTORS", defaultCollectors, platform.List),
		SnapshotDir:        platform.Lookup(l, "SNAPSHOT_DIR", "/var/cache/app/snapshots", platform.String),
		SnapshotCheck:      platform.Lookup(l, "SNAPSHOT_CHECK_INTERVAL", 15*time.Minute, platform.Duration),
		CheckpointInterval: platform.Lookup(l, "CHECKPOINT_INTERVAL", 10*time.Minute, platform.Duration),
		BuildWorkers:       platform.Lookup(l, "BUILD_WORKERS", runtime.GOMAXPROCS(0), platform.Int),
		FullTableRatio:     platform.Lookup(l, "FULL_TABLE_RATIO", DefaultFullTableRatio, platform.Float),
		Thresholds: Thresholds{
			MinBaselinePeers: platform.Lookup(l, "MIN_BASELINE_PEERS", DefaultThresholds.MinBaselinePeers, platform.Int),
			LossRatio:        platform.Lookup(l, "LOSS_RATIO", DefaultThresholds.LossRatio, platform.Float),
			RecoveryRatio:    platform.Lookup(l, "RECOVERY_RATIO", DefaultThresholds.RecoveryRatio, platform.Float),
			Hold:             platform.Lookup(l, "HOLD", DefaultThresholds.Hold, platform.Duration),
			OriginMinPeers:   platform.Lookup(l, "ORIGIN_MIN_PEERS", DefaultThresholds.OriginMinPeers, platform.Int),
			OriginShare:      platform.Lookup(l, "ORIGIN_SHARE", DefaultThresholds.OriginShare, platform.Float),
			NewNormalAfter:   platform.Lookup(l, "NEW_NORMAL_AFTER", DefaultThresholds.NewNormalAfter, platform.Duration),
		},
		RPKIURL:         platform.Lookup(l, "RPKI_URL", "http://routinator:8323/csv", platform.String),
		RPKIRefresh:     platform.Lookup(l, "RPKI_REFRESH", 10*time.Minute, platform.Duration),
		HTTPAddr:        platform.Lookup(l, "HTTP_ADDR", ":8080", platform.String),
		LogLevel:        platform.Lookup(l, "LOG_LEVEL", slog.LevelInfo, platform.LogLevel),
		ShutdownTimeout: platform.Lookup(l, "SHUTDOWN_TIMEOUT", 30*time.Second, platform.Duration),
		Replay:          platform.Lookup(l, "REPLAY", false, platform.Bool),
		SnapshotTime:    platform.Lookup(l, "SNAPSHOT_TIME", time.Time{}, platform.Time),
		GapFill:         platform.Lookup(l, "GAP_FILL", true, platform.Bool),
		GapFillDir:      platform.Lookup(l, "GAP_FILL_DIR", "/var/cache/app/updates", platform.String),
	}
	if err := l.Err(); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if cfg.Replay {
		// Today's RPKI records would misjudge historical announcements (many had no
		// records then), so replays report every origin as RPKI unknown.
		cfg.RPKIURL = ""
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
	for name, v := range map[string]string{
		"INPUT_TOPIC": c.InputTopic, "OUTPUT_TOPIC": c.OutputTopic, "SIZES_TOPIC": c.SizesTopic, "CONSUMER_GROUP": c.ConsumerGroup,
		"POSTGRES_URL": c.PostgresURL, "SNAPSHOT_BASE_URL": c.SnapshotBaseURL, "SNAPSHOT_DIR": c.SnapshotDir,
	} {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s must not be empty", name))
		}
	}
	t := c.Thresholds
	if !(t.LossRatio > 0 && t.LossRatio < t.RecoveryRatio && t.RecoveryRatio <= 1) {
		errs = append(errs, errors.New("need 0 < LOSS_RATIO < RECOVERY_RATIO <= 1"))
	}
	if t.MinBaselinePeers < 1 || t.Hold < 0 {
		errs = append(errs, errors.New("MIN_BASELINE_PEERS must be positive and HOLD not negative"))
	}
	if t.OriginMinPeers < 1 || t.OriginShare <= 0 || t.OriginShare > 1 {
		errs = append(errs, errors.New("ORIGIN_MIN_PEERS must be positive and ORIGIN_SHARE in (0, 1]"))
	}
	if c.RPKIRefresh <= 0 {
		errs = append(errs, errors.New("RPKI_REFRESH must be positive"))
	}
	if c.FullTableRatio <= 0 || c.FullTableRatio > 1 {
		errs = append(errs, errors.New("FULL_TABLE_RATIO must be in (0, 1]"))
	}
	if c.SnapshotCheck <= 0 || c.CheckpointInterval <= 0 || c.ShutdownTimeout <= 0 || c.BuildWorkers < 1 {
		errs = append(errs, errors.New("intervals, SHUTDOWN_TIMEOUT and BUILD_WORKERS must be positive"))
	}
	if c.Replay {
		if c.SnapshotTime.IsZero() {
			errs = append(errs, errors.New("replay mode needs SNAPSHOT_TIME: the historical snapshot to start from"))
		}
		errs = append(errs, platform.CheckReplayNames(map[string]string{
			"INPUT_TOPIC": c.InputTopic, "OUTPUT_TOPIC": c.OutputTopic, "SIZES_TOPIC": c.SizesTopic,
			"CONSUMER_GROUP": c.ConsumerGroup, "POSTGRES_URL": c.PostgresURL,
		}))
	}
	return errors.Join(errs...)
}
