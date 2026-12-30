// Command normalizer turns raw RIS Live messages from routing.raw into typed,
// enriched routing events on routing.normalized, one record per prefix.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/normalizer"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
)

// version is set at build time with -ldflags "-X main.version=<git sha>".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "normalizer:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := normalizer.LoadConfig()
	if err != nil {
		return err
	}
	log := platform.NewLogger(os.Stdout, cfg.LogLevel, "normalizer", version)
	reg := platform.NewRegistry()
	metrics := normalizer.NewMetrics(reg)
	ctx := context.Background()

	pool, err := postgres.Connect(ctx, cfg.PostgresURL, "normalizer", 2)
	if err != nil {
		return err
	}
	defer pool.Close()
	refdata := normalizer.NewRefdataStore(pool, cfg.RefdataRefresh, metrics, log)

	producer, err := kafka.NewProducer(kafka.ProducerConfig{
		Brokers:            cfg.KafkaBrokers,
		Topic:              cfg.OutputTopic,
		ClientID:           "normalizer",
		MaxBufferedRecords: 50_000, // ~5 s of output; Produce waits when full
		Linger:             20 * time.Millisecond,
	})
	if err != nil {
		return err
	}
	partitionsCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	partitions, err := producer.Partitions(partitionsCtx, cfg.OutputTopic)
	cancel()
	if err != nil {
		return err
	}

	consumer, err := kafka.NewConsumer(kafka.ConsumerConfig{
		Brokers:  cfg.KafkaBrokers,
		Group:    cfg.ConsumerGroup,
		Topics:   []string{cfg.InputTopic},
		ClientID: "normalizer",
	})
	if err != nil {
		return err
	}
	lag, err := kafka.NewLagMonitor(reg, cfg.KafkaBrokers, cfg.ConsumerGroup, cfg.InputTopic, log)
	if err != nil {
		return err
	}
	svc := normalizer.NewService(producer, refdata, cfg.DLQTopic, partitions, metrics, log)
	health := platform.NewHealthServer(cfg.HTTPAddr, reg, map[string]platform.ReadinessCheck{
		"kafka":   producer.Ping,
		"refdata": refdata.Ready,
	}, log)

	log.Info("starting", "input", cfg.InputTopic, "output", cfg.OutputTopic, "output_partitions", partitions)
	runErr := platform.Run(ctx,
		refdata.Run,
		health.Run,
		lag.Run,
		func(ctx context.Context) error {
			// Events are only useful with reference data, so consumption starts after
			// the first snapshot is loaded.
			select {
			case <-refdata.Loaded():
			case <-ctx.Done():
				return nil
			}
			return consumer.Run(ctx, svc)
		},
	)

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
