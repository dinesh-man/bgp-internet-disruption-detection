package replay

import (
	"compress/gzip"
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
)

// slot is the length of one RIS update file.
const slot = 5 * time.Minute

// Publisher sends records, waiting for buffer space when needed.
type Publisher interface {
	Produce(ctx context.Context, rec kafka.Record, done func(error))
	Flush(ctx context.Context) error
}

// LagSource reports how far a consumer group is behind on a topic.
type LagSource interface {
	Lag(ctx context.Context, group, topic string) (int64, error)
}

// Fetcher downloads one archive file.
type Fetcher interface {
	Fetch(ctx context.Context, url, path string) (bool, error)
}

// Job replays the update files of a time window into a replay topic.
type Job struct {
	Cfg Config
	Pub Publisher
	DL  Fetcher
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

// Run downloads and publishes the whole window, in time order across collectors.
// Records keep their historical time as the Kafka timestamp and use the live
// key (collector and peer), so per-peer order is preserved downstream.
func (j *Job) Run(ctx context.Context) error {
	start := j.Cfg.From.Truncate(slot)
	slots := make(chan slotFiles, 4) // download a few slots ahead of publishing
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		defer close(slots)
		for t := start; t.Before(j.Cfg.Until); t = t.Add(slot) {
			sf, err := j.download(gctx, t)
			if err != nil {
				return err
			}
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

func (j *Job) download(ctx context.Context, t time.Time) (slotFiles, error) {
	sf := slotFiles{start: t, files: map[string]string{}}
	paths := make([]string, len(j.Cfg.Collectors))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(j.Cfg.Workers)
	for i, c := range j.Cfg.Collectors {
		g.Go(func() error {
			path := filepath.Join(j.Cfg.CacheDir, c, "updates."+t.UTC().Format("20060102.1504")+".gz")
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				return err
			}
			_, err := j.DL.Fetch(gctx, ris.UpdatesURL(j.Cfg.BaseURL, c, t), path)
			switch {
			case errors.Is(err, ris.ErrNotFound):
				j.Log.Debug("no update file", "collector", c, "slot", t) // collector not active then
			case err != nil:
				return err
			default:
				paths[i] = path
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return sf, err
	}
	for i, c := range j.Cfg.Collectors {
		if paths[i] != "" {
			sf.files[c] = paths[i]
		}
	}
	return sf, nil
}

// publish merges the slot's files by record time and publishes the records
// inside the window.
func (j *Job) publish(ctx context.Context, sf slotFiles) error {
	h := &streams{}
	for c, path := range sf.files {
		s, err := openStream(c, path)
		if err != nil {
			return err
		}
		defer s.close()
		if err := s.advance(); err != nil {
			return err
		}
		if s.ok {
			heap.Push(h, s)
		}
	}
	for h.Len() > 0 {
		s := (*h)[0]
		u := s.cur
		if !u.Time.Before(j.Cfg.From) && u.Time.Before(j.Cfg.Until) {
			value, ok, err := toRISLive(u, s.collector, filepath.Base(s.path), s.seq)
			if err != nil {
				return err
			}
			if ok {
				j.Pub.Produce(ctx, kafka.Record{
					Key:       []byte(s.collector + ".ripe.net|" + u.PeerAddr.String()),
					Value:     value,
					Timestamp: u.Time,
					Headers: []kafka.Header{
						{Key: "source", Value: "risarchive"},
						{Key: "received_at", Value: u.Time.Format(time.RFC3339Nano)},
						{Key: "schema", Value: "rislive.message.v1"}, // same format as the live feed
					},
				}, j.onDelivery)
				if j.sent++; j.sent%50_000 == 0 {
					if err := j.waitForConsumer(ctx); err != nil {
						return err
					}
				}
			}
		}
		if err := s.advance(); err != nil {
			return err
		}
		if s.ok {
			heap.Fix(h, 0)
		} else {
			heap.Pop(h)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

func (j *Job) onDelivery(err error) {
	if err != nil {
		j.failed.Add(1)
		return
	}
	j.published.Add(1)
}

// stream is one collector's update file being read.
type stream struct {
	collector, path string
	f               *os.File
	gz              *gzip.Reader
	r               *mrt.UpdateReader
	cur             mrt.Update
	ok              bool
	seq             int
}

func openStream(collector, path string) (*stream, error) {
	f, err := os.Open(path) //nolint:gosec // path built from configuration
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &stream{collector: collector, path: path, f: f, gz: gz, r: mrt.NewUpdateReader(gz)}, nil
}

func (s *stream) advance() error {
	u, err := s.r.Next()
	switch {
	case errors.Is(err, io.EOF):
		s.ok = false
		return nil
	case err != nil:
		return fmt.Errorf("%s: %w", s.path, err)
	}
	s.cur, s.ok = u, true
	s.seq++
	return nil
}

func (s *stream) close() {
	_ = s.gz.Close()
	_ = s.f.Close()
}

// streams is a min-heap of streams by their current record's time; ties keep
// collector order stable.
type streams []*stream

func (h streams) Len() int { return len(h) }
func (h streams) Less(i, k int) bool {
	if !h[i].cur.Time.Equal(h[k].cur.Time) {
		return h[i].cur.Time.Before(h[k].cur.Time)
	}
	return h[i].collector < h[k].collector
}
func (h streams) Swap(i, k int) { h[i], h[k] = h[k], h[i] }
func (h *streams) Push(x any)   { *h = append(*h, x.(*stream)) } //nolint:forcetypeassert // heap contract
func (h *streams) Pop() any {
	old := *h
	s := old[len(old)-1]
	*h = old[:len(old)-1]
	return s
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
