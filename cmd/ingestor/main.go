// Command ingestor streams RIPE RIS Live BGP messages into the routing.raw Kafka topic.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/ingestor"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
)

// version is set at build time with -ldflags "-X main.version=<git sha>".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ingestor:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := ingestor.LoadConfig()
	if err != nil {
		return err
	}
	log := platform.NewLogger(os.Stdout, cfg.LogLevel, "ingestor", version)
	reg := platform.NewRegistry()
	metrics := ingestor.NewMetrics(reg)

	producer, err := kafka.NewProducer(kafka.ProducerConfig{
		Brokers:            cfg.KafkaBrokers,
		Topic:              cfg.KafkaTopic,
		ClientID:           "ingestor",
		MaxBufferedRecords: 100_000, // ~40 s of the live feed
		Linger:             50 * time.Millisecond,
	})
	if err != nil {
		return err
	}

	svc := ingestor.NewService(producer, metrics, log)
	ris := ingestor.NewRISClient(cfg, metrics, log)
	health := platform.NewHealthServer(cfg.HTTPAddr, reg, map[string]platform.ReadinessCheck{
		"ris":   ris.Ready,
		"kafka": producer.Ping,
	}, log)

	log.Info("starting", "topic", cfg.KafkaTopic, "brokers", cfg.KafkaBrokers)
	runErr := platform.Run(context.Background(),
		func(ctx context.Context) error { return ris.Run(ctx, svc.Handle) },
		svc.RunStats,
		health.Run,
	)

	// The source has stopped, so no new records arrive; deliver what is buffered.
	log.Info("shutting down, flushing Kafka producer", "timeout", cfg.ShutdownTimeout.String())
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
