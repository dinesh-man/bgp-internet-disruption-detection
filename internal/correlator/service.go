package correlator

import (
	"context"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

// StateStore persists and restores the engine's state.
type StateStore interface {
	Save(ctx context.Context, anomalies []*anomaly, incidents []*incident, l Lookups) error
	Load(ctx context.Context, keep func(asn uint32) bool) (State, error)
}

// Service feeds routing.anomalies into the engine and saves what changed. It
// implements kafka.Handler. routing.anomalies is keyed by the affected network,
// so each instance owns all anomalies of its networks; their open state is loaded
// from the store the first time a partition is handled after being assigned.
type Service struct {
	engine     *Engine
	store      StateStore
	lookups    Lookups
	partitions int // partition count of routing.anomalies
	metrics    *Metrics
	log        *slog.Logger

	mu     sync.Mutex // the engine is not concurrent; anomaly volume is low
	loaded map[int32]bool

	evidence  EvidenceSaver
	retention time.Duration
}

// SetEvidence enables writing evidence documents, kept for retention after an
// incident closes.
func (s *Service) SetEvidence(e EvidenceSaver, retention time.Duration) {
	s.evidence, s.retention = e, retention
}

// NewService creates a service.
func NewService(engine *Engine, store StateStore, lookups Lookups, partitions int, m *Metrics, log *slog.Logger) *Service {
	s := &Service{engine: engine, store: store, lookups: lookups, partitions: partitions, metrics: m, log: log, loaded: map[int32]bool{}}
	engine.owner = s.owner
	return s
}

func (s *Service) owner(asn uint32) int32 {
	return kafka.PartitionForKey([]byte(strconv.FormatUint(uint64(asn), 10)), s.partitions)
}

// HandlePartition implements kafka.Handler.
func (s *Service) HandlePartition(ctx context.Context, msgs []kafka.Message) error {
	if len(msgs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := msgs[0].Partition
	if !s.loaded[p] {
		l, err := s.store.Load(ctx, func(asn uint32) bool { return s.owner(asn) == p })
		if err != nil {
			return err
		}
		s.engine.restore(p, l)
		s.loaded[p] = true
		s.log.Info("partition state loaded", "partition", p, "open_incidents", len(l.incidents), "open_anomalies", len(l.open))
	}
	for _, m := range msgs {
		var a routingv1.Anomaly
		if err := proto.Unmarshal(m.Value, &a); err != nil {
			s.metrics.Anomalies.WithLabelValues("invalid").Inc()
			continue
		}
		s.engine.Apply(&a)
		s.metrics.Anomalies.WithLabelValues("applied").Inc()
	}
	return nil
}

// Flush implements kafka.Handler: it closes quiet incidents and saves the batch's
// changes in one transaction before offsets are committed. If saving fails the
// process stops and, after a restart, rebuilds its state from the store and
// re-processes the batch.
func (s *Service) Flush(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.engine.Advance()
	anomalies, incidents := s.engine.changes()
	// Evidence first: both writes are idempotent, and the incident row stores the
	// evidence's content hash, so after a crash between them a retry repeats both.
	if s.evidence != nil && len(incidents) > 0 {
		writes := make([]EvidenceWrite, 0, len(incidents))
		for _, inc := range incidents {
			w := networkEvidence(inc, s.lookups, s.engine.rules, s.retention)
			inc.evidenceHash = w.Doc.ContentHash
			writes = append(writes, w)
		}
		if err := s.evidence.Save(ctx, writes); err != nil {
			return err
		}
	}
	if err := s.store.Save(ctx, anomalies, incidents, s.lookups); err != nil {
		return err
	}
	st := s.engine.takeStats()
	s.metrics.Anomalies.WithLabelValues("duplicate").Add(float64(st.Duplicates))
	s.metrics.Anomalies.WithLabelValues("sibling").Add(float64(st.Siblings))
	s.metrics.Incidents.WithLabelValues("opened").Add(float64(len(st.Opened)))
	s.metrics.Incidents.WithLabelValues("closed").Add(float64(len(st.Closed)))
	for _, inc := range st.Opened {
		s.log.Info("incident opened", "id", inc.id, "kind", inc.kind, "asn", inc.asn, "summary", inc.summary)
	}
	for _, inc := range st.Closed {
		s.log.Info("incident closed", "id", inc.id, "kind", inc.kind, "asn", inc.asn, "summary", inc.summary)
	}
	s.updateGauges()
	return nil
}

// Revoked drops the state of partitions handed to another instance; it is
// reloaded from the store if they come back.
func (s *Service) Revoked(parts []int32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	gone := map[int32]bool{}
	for _, p := range parts {
		gone[p] = true
		delete(s.loaded, p)
	}
	s.engine.forget(func(asn uint32) bool { return !gone[s.owner(asn)] })
}

func (s *Service) updateGauges() {
	open := map[string]int{}
	for _, n := range s.engine.networks {
		if n.vis != nil {
			open[kindVisibility]++
		}
		open[kindHijack] += len(n.hijacks)
	}
	for _, k := range []string{kindVisibility, kindHijack} {
		s.metrics.OpenIncidents.WithLabelValues(k).Set(float64(open[k]))
	}
}

// Cleaner deletes old anomalies that never joined an incident.
type Cleaner interface {
	Cleanup(ctx context.Context) (int64, error)
}

// RunCleanup periodically removes old anomalies that never joined an incident.
func (s *Service) RunCleanup(ctx context.Context, every time.Duration) error {
	c, ok := s.store.(Cleaner)
	if !ok {
		return nil
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if n, err := c.Cleanup(ctx); err != nil {
				s.log.Warn("cleanup failed", "error", err)
			} else if n > 0 {
				s.log.Info("old anomalies removed", "rows", n)
			}
		}
	}
}
