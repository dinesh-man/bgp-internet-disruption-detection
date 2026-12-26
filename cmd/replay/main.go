// Command replay publishes RIPE RIS archive update files for a time window to a
// replay topic, so a historical event runs through an isolated copy of the
// pipeline. It exits when the window has been published.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/replay"
)

// version is set at build time with -ldflags "-X main.version=<git sha>".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "replay:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := replay.LoadConfig()
	if err != nil {
		return err
	}
	log := platform.NewLogger(os.Stdout, cfg.LogLevel, "replay", version)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	producer, err := kafka.NewProducer(kafka.ProducerConfig{
		Brokers: cfg.KafkaBrokers, Topic: cfg.Topic, ClientID: "replay", MaxBufferedRecords: 100_000,
	})
	if err != nil {
		return err
	}
	defer producer.Close(cfg.Timeout) //nolint:errcheck // flushed explicitly at the end of Run
	lag, err := kafka.NewLagReader(cfg.KafkaBrokers)
	if err != nil {
		return err
	}
	defer lag.Close()
	job := &replay.Job{
		Cfg: cfg, Pub: producer, Log: log,
		Lag: lag,
		DL:  &ris.Downloader{HTTP: &http.Client{Timeout: 0, Transport: &http.Transport{ResponseHeaderTimeout: time.Minute}}, Log: log},
	}
	log.Info("replaying", "from", cfg.From, "until", cfg.Until, "collectors", cfg.Collectors, "topic", cfg.Topic)
	return job.Run(ctx)
}
