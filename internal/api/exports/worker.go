package exports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	evidencedoc "github.com/dinesh-man/bgp-internet-disruption-detection/internal/evidence"
)

// Format names the layout of a download, in its manifest line.
const Format = "bgp-evidence-export/v1"

// WorkerStore is the data access the worker needs.
type WorkerStore interface {
	Claim(ctx context.Context, lease time.Duration) (Export, bool, error)
	Extend(ctx context.Context, id string, lease time.Duration) error
	Finish(ctx context.Context, id string, incidents, chunks int, expiresAt time.Time) error
	Fail(ctx context.Context, id, reason string) error
	Listen(ctx context.Context, onReady, wake func()) error
	Incidents(ctx context.Context, r Request, fn func(IncidentRow) error) error
	Evidence(ctx context.Context, ids []string) (map[string]evidencedoc.Stored, error)
	DeleteChunks(ctx context.Context, exportID string) error
	WriteChunk(ctx context.Context, exportID string, seq int, lines []string, expiresAt time.Time) error
}

// WorkerConfig tunes the worker.
type WorkerConfig struct {
	Concurrency int           // exports built at once by this process
	Lease       time.Duration // a running export not renewed for this long is claimed again
	TTL         time.Duration // how long a result can be downloaded
	ChunkBytes  int           // target size of one result chunk (MongoDB documents are at most 16 MB)
}

// Worker builds queued exports. It is woken by PostgreSQL NOTIFY when an export
// is queued, and claims everything waiting whenever its listener (re)connects.
// The only timer is lease expiry: an export whose worker died is claimed again
// once its lease has run out.
type Worker struct {
	store WorkerStore
	cfg   WorkerConfig
	log   *slog.Logger
	wake  chan struct{}
	now   func() time.Time
}

// NewWorker returns a worker.
func NewWorker(store WorkerStore, cfg WorkerConfig, log *slog.Logger) *Worker {
	return &Worker{store: store, cfg: cfg, log: log, wake: make(chan struct{}, 1), now: time.Now}
}

func (w *Worker) signal() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Run builds exports until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { w.listen(ctx) })
	for range max(w.cfg.Concurrency, 1) {
		wg.Go(func() {
			for {
				w.drain(ctx)
				select {
				case <-ctx.Done():
					return
				case <-w.wake:
				case <-time.After(w.cfg.Lease):
				}
			}
		})
	}
	wg.Wait()
}

// listen keeps the NOTIFY listener connected, reconnecting with backoff.
func (w *Worker) listen(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		err := w.store.Listen(ctx, func() { backoff = time.Second; w.signal() }, w.signal)
		if ctx.Err() != nil {
			return
		}
		w.log.Warn("export listener disconnected; reconnecting", "error", err, "in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

// drain builds exports until none is waiting.
func (w *Worker) drain(ctx context.Context) {
	for ctx.Err() == nil {
		e, ok, err := w.store.Claim(ctx, w.cfg.Lease)
		if err != nil {
			if ctx.Err() == nil {
				w.log.Error("claiming an export failed", "error", err)
			}
			return
		}
		if !ok {
			return
		}
		w.signal() // another worker may take the next one meanwhile
		start := time.Now()
		if err := w.build(ctx, e); err != nil {
			if ctx.Err() != nil {
				return // shutting down: the lease runs out and the export is claimed again
			}
			w.log.Error("export failed", "export_id", e.ID, "error", err)
			if ferr := w.store.Fail(context.WithoutCancel(ctx), e.ID, "the export could not be built"); ferr != nil {
				w.log.Error("recording a failed export failed", "export_id", e.ID, "error", ferr)
			}
			continue
		}
		w.log.Info("export built", "export_id", e.ID, "took", time.Since(start).Round(time.Millisecond).String())
	}
}

// build writes the export's result: a manifest line, one line per incident with
// its evidence, and an end line with the count, in chunks of about ChunkBytes.
func (w *Worker) build(ctx context.Context, e Export) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() { // renew the lease while building
		t := time.NewTicker(w.cfg.Lease / 3)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := w.store.Extend(ctx, e.ID, w.cfg.Lease); err != nil {
					cancel(fmt.Errorf("renewing the lease: %w", err))
					return
				}
			}
		}
	}()
	expires := w.now().Add(w.cfg.TTL).UTC()
	if err := w.store.DeleteChunks(ctx, e.ID); err != nil { // a previous attempt's partial result
		return err
	}
	out := &chunker{ctx: ctx, store: w.store, exportID: e.ID, expires: expires, limit: w.cfg.ChunkBytes}
	if err := out.add(manifestLine{Type: "manifest", Format: Format, ExportID: e.ID, Request: requestDTO(e.Request), GeneratedAt: w.now().UTC()}); err != nil {
		return err
	}
	n := 0
	batch := make([]IncidentRow, 0, 500)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		ids := make([]string, len(batch))
		for i, r := range batch {
			ids[i] = r.ID
		}
		docs, err := w.store.Evidence(ctx, ids)
		if err != nil {
			return err
		}
		for _, r := range batch {
			l := incidentLine{Type: "incident", Incident: incidentDTO(r)}
			if d, ok := docs[r.ID]; ok {
				ev := shared.EvidenceDocument(d)
				l.Evidence = &ev
			}
			if err := out.add(l); err != nil {
				return err
			}
			n++
		}
		batch = batch[:0]
		return nil
	}
	if err := w.store.Incidents(ctx, e.Request, func(r IncidentRow) error {
		batch = append(batch, r)
		if len(batch) == cap(batch) {
			return flush()
		}
		return nil
	}); err != nil {
		return errors.Join(err, context.Cause(ctx))
	}
	if err := flush(); err != nil {
		return err
	}
	if err := out.add(endLine{Type: "end", Incidents: n}); err != nil {
		return err
	}
	if err := out.flush(); err != nil {
		return err
	}
	return w.store.Finish(ctx, e.ID, n, out.seq, expires)
}

type manifestLine struct {
	Type        string                 `json:"type"`
	Format      string                 `json:"format"`
	ExportID    string                 `json:"export_id"`
	Request     contract.ExportRequest `json:"request"`
	GeneratedAt time.Time              `json:"generated_at"`
}

type incidentLine struct {
	Type     string                   `json:"type"`
	Incident contract.IncidentSummary `json:"incident"`
	Evidence *contract.Evidence       `json:"evidence"`
}

type endLine struct {
	Type      string `json:"type"`
	Incidents int    `json:"incidents"`
}

// chunker groups result lines into chunks of about limit bytes.
type chunker struct {
	ctx      context.Context //nolint:containedctx // scoped to one build
	store    WorkerStore
	exportID string
	expires  time.Time
	limit    int
	lines    []string
	size     int
	seq      int
}

func (c *chunker) add(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if c.size+len(b) > c.limit && len(c.lines) > 0 {
		if err := c.flush(); err != nil {
			return err
		}
	}
	c.lines = append(c.lines, string(b))
	c.size += len(b)
	return nil
}

func (c *chunker) flush() error {
	if len(c.lines) == 0 {
		return nil
	}
	if err := c.store.WriteChunk(c.ctx, c.exportID, c.seq, c.lines, c.expires); err != nil {
		return err
	}
	c.seq++
	c.lines, c.size = nil, 0
	return nil
}
