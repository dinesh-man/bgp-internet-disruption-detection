// Command correlator turns prefix-level anomalies from routing.anomalies into
// incidents stored in PostgreSQL.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/correlator"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
)

// version is set at build time with -ldflags "-X main.version=<git sha>".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "correlator:", err)
		os.Exit(1)
	}
}

// lookups combines network sizes and reference data.
type lookups struct {
	*correlator.Sizes
	*correlator.Networks
}

func (l lookups) CountryPrefixes() map[string]int { return l.Networks.CountryPrefixes(l.Size) }

func run() error {
	cfg, err := correlator.LoadConfig()
	if err != nil {
		return err
	}
	log := platform.NewLogger(os.Stdout, cfg.LogLevel, "correlator", version)
	reg := platform.NewRegistry()
	metrics := correlator.NewMetrics(reg)
	ctx := context.Background()

	pool, err := postgres.Connect(ctx, cfg.PostgresURL, "correlator", 4)
	if err != nil {
		return err
	}
	defer pool.Close()
	networks := correlator.NewNetworks(pool, cfg.RefdataRefresh, log)
	sizes := correlator.NewSizes(cfg.Rules.SizeMaxAge)
	sizesReader, err := kafka.NewTableReader(cfg.KafkaBrokers, cfg.SizesTopic, "correlator-sizes")
	if err != nil {
		return err
	}
	// The partition count of routing.anomalies tells which networks this instance owns.
	partCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	partitions, err := kafka.TopicPartitions(partCtx, cfg.KafkaBrokers, cfg.AnomalyTopic)
	cancel()
	if err != nil {
		return err
	}

	evidence, err := correlator.ConnectEvidence(ctx, cfg.MongoURL)
	if err != nil {
		return err
	}
	defer evidence.Close(context.Background()) //nolint:errcheck // best effort on shutdown

	lk := lookups{sizes, networks}
	svc := correlator.NewService(correlator.NewEngine(cfg.Rules, lk), correlator.NewStore(pool), lk, partitions, metrics, log)
	svc.SetEvidence(evidence, cfg.Retention)
	rollup := &correlator.CountryRollup{
		Pool: pool, Evidence: evidence, Lookups: lk, Rules: cfg.Rules, Retention: cfg.Retention, Metrics: metrics, Log: log,
	}
	consumer, err := kafka.NewConsumer(kafka.ConsumerConfig{
		Brokers:   cfg.KafkaBrokers,
		Group:     cfg.ConsumerGroup,
		Topics:    []string{cfg.AnomalyTopic},
		ClientID:  "correlator",
		OnRevoked: svc.Revoked,
	})
	if err != nil {
		return err
	}
	lag, err := kafka.NewLagMonitor(reg, cfg.KafkaBrokers, cfg.ConsumerGroup, cfg.AnomalyTopic, log)
	if err != nil {
		return err
	}
	ready := func(context.Context) error {
		select {
		case <-networks.Loaded():
		default:
			return errors.New("reference data not loaded")
		}
		select {
		case <-sizesReader.CaughtUp():
			return nil
		default:
			return errors.New("network sizes not loaded")
		}
	}
	health := platform.NewHealthServer(cfg.HTTPAddr, reg, map[string]platform.ReadinessCheck{
		"kafka": consumer.Ping, "lookups": ready, "mongodb": evidence.Ping,
	}, log)

	log.Info("starting", "input", cfg.AnomalyTopic, "sizes", cfg.SizesTopic, "partitions", partitions, "rules", fmt.Sprintf("%+v", cfg.Rules))
	return platform.Run(ctx,
		networks.Run,
		health.Run,
		lag.Run,
		func(ctx context.Context) error {
			return sizesReader.Run(ctx, func(m kafka.Message) {
				sizes.Apply(m)
				metrics.SizedNetworks.Set(float64(sizes.Networks()))
			})
		},
		func(ctx context.Context) error {
			// Incidents need network sizes and names, so consumption starts once both are loaded.
			for _, ch := range []<-chan struct{}{networks.Loaded(), sizesReader.CaughtUp()} {
				select {
				case <-ch:
				case <-ctx.Done():
					return nil
				}
			}
			log.Info("lookups loaded; consuming anomalies", "sized_networks", sizes.Networks())
			return consumer.Run(ctx, svc)
		},
		func(ctx context.Context) error { return svc.RunCleanup(ctx, time.Hour) },
		func(ctx context.Context) error {
			<-sizesReader.CaughtUp() // country totals need network sizes
			return rollup.Run(ctx, time.Minute)
		},
	)
}
