package replay

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
)

// Publisher sends records, waiting for buffer space when needed.
type Publisher interface {
	Produce(ctx context.Context, rec kafka.Record, done func(error))
	Flush(ctx context.Context) error
}

// LagSource reports how far a consumer group is behind on a topic.
type LagSource interface {
	Lag(ctx context.Context, group, topic string) (int64, error)
}

// Job replays the update files of a time window into a replay topic.
type Job struct {
	Cfg Config
	Pub Publisher
	DL  ris.Fetcher
	Lag LagSource // optional: without it, publishing never pauses
	Log *slog.Logger

	published, failed atomic.Int64
	sent              int64
}

// slotFiles are one 5-minute slot's downloaded files, by collector.
type slotFiles struct {
	start time.Time
	files map[string]string
}

func (j *Job) updateFiles() *ris.UpdateFiles {
	return &ris.UpdateFiles{BaseURL: j.Cfg.BaseURL, Collectors: j.Cfg.Collectors, Dir: j.Cfg.CacheDir, Workers: j.Cfg.Workers, DL: j.DL, Log: j.Log}
}

// Run downloads and publishes the whole window, in time order across collectors.
// Records keep their historical time as the Kafka timestamp and use the live
// key (collector and peer), so per-peer order is preserved downstream.
func (j *Job) Run(ctx context.Context) error {
	start := j.Cfg.From.Truncate(ris.Slot)
	src := j.updateFiles()
	slots := make(chan slotFiles, 4) // download a few slots ahead of publishing
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		defer close(slots)
		for t := start; t.Before(j.Cfg.Until); t = t.Add(ris.Slot) {
			files, err := src.Slot(gctx, t)
			if err != nil {
				return err
			}
			sf := slotFiles{start: t, files: files}
			select {
			case slots <- sf:
			case <-gctx.Done():
				return gctx.Err()
			}
		}
		return nil
	})
	g.Go(func() error {
		began := time.Now()
		for sf := range slots {
			if err := j.publish(gctx, sf); err != nil {
				return err
			}
			if sf.start.Minute() == 0 {
				j.Log.Info("replay progress", "history_time", sf.start, "published", j.published.Load(),
					"elapsed", time.Since(began).Round(time.Second).String())
			}
		}
		return nil
	})
	if err := g.Wait(); err != nil {
		return err
	}
	if err := j.Pub.Flush(ctx); err != nil {
		return fmt.Errorf("flush: %w", err)
	}
	if n := j.failed.Load(); n > 0 {
		return fmt.Errorf("%d records could not be published", n)
	}
	j.Log.Info("replay finished", "from", j.Cfg.From, "until", j.Cfg.Until, "published", j.published.Load())
	return nil
}

// publish merges the slot's files by record time and publishes the records
// inside the window.
func (j *Job) publish(ctx context.Context, sf slotFiles) error {
	return ris.MergeFiles(ctx, sf.files, func(collector, file string, seq int, u mrt.Update) error {
		if u.Time.Before(j.Cfg.From) || !u.Time.Before(j.Cfg.Until) {
			return nil
		}
		value, ok, err := toRISLive(u, collector, file, seq)
		if err != nil || !ok {
			return err
		}
		j.Pub.Produce(ctx, kafka.Record{
			Key:       []byte(collector + ".ripe.net|" + u.PeerAddr.String()),
			Value:     value,
			Timestamp: u.Time,
			Headers: []kafka.Header{
				{Key: "source", Value: "risarchive"},
				{Key: "received_at", Value: u.Time.Format(time.RFC3339Nano)},
				{Key: "schema", Value: "rislive.message.v1"}, // same format as the live feed
			},
		}, j.onDelivery)
		if j.sent++; j.sent%50_000 == 0 {
			return j.waitForConsumer(ctx)
		}
		return nil
	})
}

func (j *Job) onDelivery(err error) {
	if err != nil {
		j.failed.Add(1)
		return
	}
	j.published.Add(1)
}

// waitForConsumer pauses while the replay normalizer is more than MaxLag records
// behind. The replay topics have size caps, and reading archive files is much
// faster than processing them: without this, Kafka could delete records before
// they were processed and the replay would silently miss data.
func (j *Job) waitForConsumer(ctx context.Context) error {
	if j.Lag == nil {
		return nil
	}
	for {
		lag, err := j.Lag.Lag(ctx, j.Cfg.LagGroup, j.Cfg.Topic)
		if err != nil {
			return fmt.Errorf("backpressure: %w", err)
		}
		if lag <= j.Cfg.MaxLag {
			return nil
		}
		j.Log.Debug("waiting for the replay pipeline", "lag", lag)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
