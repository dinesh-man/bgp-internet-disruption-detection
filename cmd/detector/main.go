// Command detector keeps a live picture of which peers can see each prefix and
// publishes visibility-loss anomalies to routing.anomalies.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/detector"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
)

// version is set at build time with -ldflags "-X main.version=<git sha>".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "detector:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := detector.LoadConfig()
	if err != nil {
		return err
	}
	log := platform.NewLogger(os.Stdout, cfg.LogLevel, "detector", version)
	reg := platform.NewRegistry()
	metrics := detector.NewMetrics(reg)
	ctx := context.Background()

	pool, err := postgres.Connect(ctx, cfg.PostgresURL, "detector", 2)
	if err != nil {
		return err
	}
	defer pool.Close()

	producer, err := kafka.NewProducer(kafka.ProducerConfig{
		Brokers:            cfg.KafkaBrokers,
		Topic:              cfg.OutputTopic,
		ClientID:           "detector",
		MaxBufferedRecords: 10_000,
		Linger:             50 * time.Millisecond,
	})
	if err != nil {
		return err
	}
	partitionsCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	partitions, err := producer.Partitions(partitionsCtx, cfg.InputTopic)
	cancel()
	if err != nil {
		return err
	}

	if err := os.MkdirAll(cfg.SnapshotDir, 0o750); err != nil {
		return fmt.Errorf("snapshot directory: %w", err)
	}
	snapshots := &detector.Snapshots{
		BaseURL:    cfg.SnapshotBaseURL,
		Collectors: cfg.Collectors,
		Dir:        cfg.SnapshotDir,
		Time:       cfg.SnapshotTime,
		// No total timeout (large files are slow); stalled downloads are aborted by
		// the downloader, and a server that never answers by the header timeout.
		HTTP: &http.Client{Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ResponseHeaderTimeout: time.Minute,
			TLSHandshakeTimeout:   30 * time.Second,
		}},
		Log: log,
	}
	svc := detector.NewService(cfg, partitions, producer, detector.NewCheckpointStore(pool, cfg.InputTopic), snapshots, metrics, log)
	if cfg.GapFill {
		if err := os.MkdirAll(cfg.GapFillDir, 0o750); err != nil {
			return fmt.Errorf("gap fill directory: %w", err)
		}
		svc.SetArchive(&ris.UpdateFiles{
			BaseURL: cfg.SnapshotBaseURL, Collectors: cfg.Collectors, Dir: cfg.GapFillDir, Workers: 8,
			DL: &ris.Downloader{HTTP: snapshots.HTTP, Log: log}, Log: log,
		})
	}
	consumer, err := kafka.NewConsumer(kafka.ConsumerConfig{
		Brokers:    cfg.KafkaBrokers,
		Group:      cfg.ConsumerGroup,
		Topics:     []string{cfg.InputTopic},
		ClientID:   "detector",
		Assignment: svc,
	})
	if err != nil {
		return err
	}
	svc.SetControl(consumer)
	lag, err := kafka.NewPositionLagMonitor(reg, cfg.KafkaBrokers, cfg.ConsumerGroup, cfg.InputTopic, svc.Positions, log)
	if err != nil {
		return err
	}
	sizesCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	sizesPartitions, err := producer.Partitions(sizesCtx, cfg.SizesTopic)
	cancel()
	if err != nil {
		return err
	}
	svc.SetNetworkSizes(cfg.SizesTopic, sizesPartitions)
	components := []platform.Component{svc.Run}
	if cfg.RPKIURL != "" {
		rpki := &detector.RPKI{
			URL: cfg.RPKIURL, Refresh: cfg.RPKIRefresh, Log: log, Metrics: metrics,
			HTTP: &http.Client{Timeout: 2 * time.Minute},
		}
		svc.SetRPKI(rpki)
		components = append(components, rpki.Run)
	}

	health := platform.NewHealthServer(cfg.HTTPAddr, reg, map[string]platform.ReadinessCheck{
		"kafka":      producer.Ping,
		"partitions": svc.Ready,
	}, log)

	log.Info("starting", "input", cfg.InputTopic, "output", cfg.OutputTopic, "input_partitions", partitions,
		"collectors", len(cfg.Collectors), "thresholds", fmt.Sprintf("%+v", cfg.Thresholds))
	// Leaving the consumer group on shutdown revokes the partitions, which saves a
	// final checkpoint for each; the producer is closed only afterwards.
	runErr := platform.Run(ctx, append(components,
		health.Run,
		lag.Run,
		func(ctx context.Context) error { return consumer.Run(ctx, svc) },
	)...)
	if err := producer.Close(cfg.ShutdownTimeout); err != nil {
		log.Error("flush incomplete", "error", err)
		if runErr == nil {
			runErr = err
		}
	}
	if runErr != nil {
		return runErr
	}
	log.Info("stopped cleanly")
	return nil
}
