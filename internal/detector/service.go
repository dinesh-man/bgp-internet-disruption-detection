package detector

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

const (
	kindVisibilityLoss = "visibility_loss"
	schemaAnomaly      = "routing.v1.Anomaly"
)

// PartitionControl is the part of the Kafka consumer the service steers.
type PartitionControl interface {
	ResumeAt(topic string, offsets map[int32]int64)
	Pause(topic string, partitions []int32)
	ListOffsets(ctx context.Context, topic string, partitions []int32, millis int64) (map[int32]int64, error)
}

// Producer publishes anomalies.
type Producer interface {
	Produce(ctx context.Context, rec kafka.Record, done func(error))
	Flush(ctx context.Context) error
}

// Checkpointer saves and loads partition checkpoints.
type Checkpointer interface {
	Save(ctx context.Context, partition int32, offset int64, snapshotTime time.Time, data []byte) error
	Load(ctx context.Context, partition int32) (Checkpoint, bool, error)
}

// SnapshotSource provides cached snapshot files.
type SnapshotSource interface {
	Sync(ctx context.Context) ([]SnapshotFile, bool, error)
}

// owned is one assigned partition; state is nil while it is being loaded.
type owned struct {
	mu    sync.Mutex
	state *partitionState
}

// Service applies routing events to the state of the partitions this instance
// owns and publishes anomalies. It implements kafka.Handler and
// kafka.AssignmentHandler. Loading, checkpoints and snapshot refreshes run on one
// goroutine (Run), so they never race with each other.
type Service struct {
	cfg        Config
	partitions int // partition count of the input topic
	control    PartitionControl
	prod       Producer
	store      Checkpointer
	snapshots  SnapshotSource
	metrics    *Metrics
	log        *slog.Logger

	mu      sync.Mutex
	owned   map[int32]*owned
	pending []int32       // assigned partitions waiting to be loaded
	wake    chan struct{} // signals Run that pending is not empty

	deliveryMu  sync.Mutex
	deliveryErr error
}

// NewService creates a service; SetControl must be called before Run.
func NewService(cfg Config, partitions int, prod Producer, store Checkpointer, snaps SnapshotSource, m *Metrics, log *slog.Logger) *Service {
	return &Service{
		cfg: cfg, partitions: partitions, prod: prod, store: store, snapshots: snaps, metrics: m, log: log,
		owned: make(map[int32]*owned), wake: make(chan struct{}, 1),
	}
}

// SetControl connects the consumer, which is created after the service.
func (s *Service) SetControl(c PartitionControl) { s.control = c }

// Assigned implements kafka.AssignmentHandler.
func (s *Service) Assigned(parts []int32) {
	s.mu.Lock()
	for _, p := range parts {
		s.owned[p] = &owned{}
	}
	s.pending = append(s.pending, parts...)
	s.mu.Unlock()
	s.log.Info("partitions assigned", "partitions", parts)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Revoked implements kafka.AssignmentHandler: revoked partitions are saved so the
// next owner resumes from a fresh checkpoint; lost ones are only dropped.
func (s *Service) Revoked(parent context.Context, parts []int32, lost bool) {
	// The consumer may already be closing; saving must still complete.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), s.cfg.ShutdownTimeout)
	defer cancel()
	for _, p := range parts {
		s.mu.Lock()
		o := s.owned[p]
		delete(s.owned, p)
		s.mu.Unlock()
		if o == nil || lost {
			continue
		}
		o.mu.Lock()
		st := o.state
		o.mu.Unlock()
		if st != nil {
			if err := s.saveCheckpoint(ctx, o); err != nil {
				s.log.Error("checkpoint on revoke failed", "partition", p, "error", err)
			}
		}
	}
	s.log.Info("partitions revoked", "partitions", parts, "lost", lost)
}

// Ready reports whether every owned partition has its state loaded.
func (s *Service) Ready(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for p, o := range s.owned {
		o.mu.Lock()
		loaded := o.state != nil
		o.mu.Unlock()
		if !loaded {
			return fmt.Errorf("partition %d is loading", p)
		}
	}
	return nil
}

// Run loads assigned partitions, saves checkpoints and refreshes baselines from
// new snapshots until ctx is cancelled.
func (s *Service) Run(ctx context.Context) error {
	checkpoints := time.NewTicker(s.cfg.CheckpointInterval)
	defer checkpoints.Stop()
	snapshots := time.NewTicker(s.cfg.SnapshotCheck)
	defer snapshots.Stop()
	stats := time.NewTicker(30 * time.Second)
	defer stats.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
			s.mu.Lock()
			parts := s.pending
			s.pending = nil
			s.mu.Unlock()
			if err := s.load(ctx, parts); err != nil && ctx.Err() == nil {
				// Without state the partitions cannot be processed; retry shortly.
				s.log.Error("loading partitions failed; retrying", "partitions", parts, "error", err)
				s.retryLater(ctx, parts)
			}
		case <-checkpoints.C:
			s.checkpointAll(ctx)
		case <-snapshots.C:
			if err := s.refresh(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("snapshot refresh failed; keeping current baselines", "error", err)
			}
		case <-stats.C:
			s.updateGauges()
		}
	}
}

func (s *Service) retryLater(ctx context.Context, parts []int32) {
	go func() {
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
			s.mu.Lock()
			for _, p := range parts {
				if _, ok := s.owned[p]; ok {
					s.pending = append(s.pending, p)
				}
			}
			s.mu.Unlock()
			select {
			case s.wake <- struct{}{}:
			default:
			}
		}
	}()
}

// load starts partitions from their checkpoints where possible and builds the rest
// from the latest snapshot.
func (s *Service) load(ctx context.Context, parts []int32) error {
	parts = s.stillOwned(parts)
	if len(parts) == 0 {
		return nil
	}
	starts, err := s.control.ListOffsets(ctx, s.cfg.InputTopic, parts, kafka.OffsetEarliest)
	if err != nil {
		return err
	}
	ready := map[int32]*partitionState{}
	var need []int32
	for _, p := range parts {
		c, ok, err := s.store.Load(ctx, p)
		switch {
		case err != nil:
			s.log.Warn("checkpoint unreadable; rebuilding from snapshot", "partition", p, "error", err)
		case !ok:
		case c.partitions != s.partitions:
			s.log.Info("checkpoint is for a different partition count; rebuilding", "partition", p)
		case c.state.offset < starts[p]:
			s.log.Info("checkpoint is older than Kafka's history; rebuilding", "partition", p)
		default:
			ready[p] = c.state
			s.metrics.Checkpoints.WithLabelValues("checkpoint").Inc()
			continue
		}
		need = append(need, p)
	}
	if len(need) > 0 {
		b, err := s.build(ctx, need)
		if err != nil {
			return err
		}
		for p, st := range b {
			ready[p] = st
		}
		s.metrics.Checkpoints.WithLabelValues("snapshot").Add(float64(len(need)))
	}
	s.install(ready)
	return nil
}

// build creates partition states from the latest snapshot, positioned at the
// snapshot time in Kafka.
func (s *Service) build(ctx context.Context, parts []int32) (map[int32]*partitionState, error) {
	started := time.Now()
	files, _, err := s.snapshots.Sync(ctx)
	if err != nil {
		return nil, err
	}
	b, err := buildPartitions(ctx, files, parts, s.partitions, s.cfg.FullTableRatio, s.cfg.BuildWorkers)
	if err != nil {
		return nil, err
	}
	at, err := s.control.ListOffsets(ctx, s.cfg.InputTopic, parts, b.snapshotTime.UnixMilli())
	if err != nil {
		return nil, err
	}
	starts, err := s.control.ListOffsets(ctx, s.cfg.InputTopic, parts, kafka.OffsetEarliest)
	if err != nil {
		return nil, err
	}
	for p, st := range b.states {
		st.offset = at[p]
		// Kafka no longer holds everything since the snapshot: the state misses
		// the changes in between until the next snapshot.
		st.warming = at[p] == starts[p] && starts[p] > 0
	}
	s.metrics.BuildSeconds.Observe(time.Since(started).Seconds())
	s.metrics.SnapshotTime.Set(float64(b.snapshotTime.Unix()))
	s.metrics.Peers.Set(float64(b.peers))
	s.log.Info("state built from snapshot", "partitions", parts, "snapshot_time", b.snapshotTime,
		"full_table_peers", b.peers, "duration", time.Since(started).Round(time.Second).String())
	return b.states, nil
}

// carryOver copies open anomalies (status, timing and baseline) from old to new,
// so a baseline taken from a snapshot during an outage does not hide it.
func carryOver(old, st *partitionState) {
	for id := range old.watch {
		s := old.status[id]
		if s != statusLost && s != statusRecovering {
			continue
		}
		nid := st.lookupOrAdd(old.prefixes[id])
		nb := st.baseline(nid)
		clear(nb)
		for i, k := range old.peers.keys {
			if old.baseline(id).has(i) {
				if j, ok := st.peers.index[k]; ok {
					nb.set(j)
				}
			}
		}
		st.status[nid], st.since[nid], st.startedAt[nid] = s, old.since[id], old.startedAt[id]
		st.watch[nid] = struct{}{}
	}
}

// install makes loaded states live, carrying over open anomalies from any state
// they replace, and resumes their partitions.
func (s *Service) install(states map[int32]*partitionState) {
	offsets := map[int32]int64{}
	s.mu.Lock()
	for p, st := range states {
		o := s.owned[p]
		if o == nil {
			continue // revoked while loading
		}
		o.mu.Lock()
		if o.state != nil {
			carryOver(o.state, st)
		}
		o.state = st
		o.mu.Unlock()
		offsets[p] = st.offset
		s.log.Info("partition ready", "partition", p, "offset", st.offset, "prefixes", len(st.prefixes),
			"snapshot_time", st.snapshotTime, "warming_up", st.warming)
	}
	s.mu.Unlock()
	if len(offsets) > 0 {
		s.control.ResumeAt(s.cfg.InputTopic, offsets)
	}
	s.updateGauges()
}

// refresh rebuilds every owned partition when RIPE has published a newer snapshot.
func (s *Service) refresh(ctx context.Context) error {
	_, changed, err := s.snapshots.Sync(ctx)
	if err != nil || !changed {
		return err
	}
	var parts []int32
	s.mu.Lock()
	for p, o := range s.owned {
		o.mu.Lock()
		if o.state != nil {
			parts = append(parts, p)
		}
		o.mu.Unlock()
	}
	s.mu.Unlock()
	if len(parts) == 0 {
		return nil
	}
	s.log.Info("newer snapshot available; rebuilding state", "partitions", parts)
	states, err := s.build(ctx, parts)
	if err != nil {
		return err
	}
	s.control.Pause(s.cfg.InputTopic, parts)
	s.install(states)
	return nil
}

// checkpointAll saves every loaded partition.
func (s *Service) checkpointAll(ctx context.Context) {
	s.mu.Lock()
	all := make([]*owned, 0, len(s.owned))
	for _, o := range s.owned {
		all = append(all, o)
	}
	s.mu.Unlock()
	total := 0
	for _, o := range all {
		n, err := s.saveCheckpointSized(ctx, o)
		if err != nil {
			s.log.Error("checkpoint failed", "error", err)
			continue
		}
		total += n
	}
	if total > 0 {
		s.metrics.CheckpointBytes.Set(float64(total))
		s.log.Info("checkpoint saved", "partitions", len(all), "bytes", total)
	}
}

func (s *Service) saveCheckpoint(ctx context.Context, o *owned) error {
	_, err := s.saveCheckpointSized(ctx, o)
	return err
}

// saveCheckpointSized encodes the partition at a batch boundary — after flushing
// the anomalies it produced, so a saved position never skips an undelivered
// anomaly — and writes it outside the lock.
func (s *Service) saveCheckpointSized(ctx context.Context, o *owned) (int, error) {
	o.mu.Lock()
	st := o.state
	if st == nil {
		o.mu.Unlock()
		return 0, nil
	}
	if err := s.prod.Flush(ctx); err != nil {
		o.mu.Unlock()
		return 0, err
	}
	data, err := encodeCheckpoint(Checkpoint{partitions: s.partitions, state: st})
	id, offset, snap := st.id, st.offset, st.snapshotTime
	o.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(data), s.store.Save(ctx, id, offset, snap, data)
}

// HandlePartition implements kafka.Handler.
func (s *Service) HandlePartition(ctx context.Context, msgs []kafka.Message) error {
	if len(msgs) == 0 {
		return nil
	}
	s.mu.Lock()
	o := s.owned[msgs[0].Partition]
	s.mu.Unlock()
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	st := o.state
	if st == nil {
		return nil // still loading; the partition resumes at the right offset afterwards
	}
	th := s.cfg.Thresholds
	var last kafka.Message
	for _, m := range msgs {
		if m.Offset < st.offset {
			continue
		}
		s.apply(ctx, st, m, th)
		st.offset, last = m.Offset+1, m
	}
	st.advance(st.watermark, th, func(tr transition) { s.publish(ctx, st, tr, last) })
	return nil
}

func (s *Service) apply(ctx context.Context, st *partitionState, m kafka.Message, th Thresholds) {
	var ev routingv1.RoutingEvent
	if err := proto.Unmarshal(m.Value, &ev); err != nil {
		s.metrics.Events.WithLabelValues("invalid").Inc()
		return
	}
	addr, err := netip.ParseAddr(ev.GetPeer())
	if err != nil {
		s.metrics.Events.WithLabelValues("invalid").Inc()
		return
	}
	peer := peerKey{Collector: collectorName(ev.GetCollector()), Addr: addr}
	t := ev.GetEventTime().AsTime().UnixNano()

	if ps := ev.GetPeerState(); ps != nil {
		if ps.GetState() == routingv1.PeerState_PEER_STATE_DOWN {
			st.peerDown(peer)
			s.metrics.Events.WithLabelValues("peer_down").Inc()
		} else {
			st.peerUp(peer)
			s.metrics.Events.WithLabelValues("peer_up").Inc()
		}
		return
	}
	r := ev.GetRoute()
	prefix, err := netip.ParsePrefix(r.GetPrefix())
	if err != nil {
		s.metrics.Events.WithLabelValues("invalid").Inc()
		return
	}
	var (
		tr transition
		ok bool
	)
	if r.GetAction() == routingv1.Action_ACTION_WITHDRAW {
		tr, ok = st.withdraw(prefix, peer, t, th)
		s.metrics.Events.WithLabelValues("withdraw").Inc()
	} else {
		tr, ok = st.announce(prefix, peer, r.GetOriginAsn(), t, th)
		s.metrics.Events.WithLabelValues("announce").Inc()
	}
	if ok {
		s.publish(ctx, st, tr, m)
	}
}

// publish produces one anomaly record, keyed by origin network so all anomalies
// of a network reach the same correlator instance.
func (s *Service) publish(ctx context.Context, st *partitionState, tr transition, src kafka.Message) {
	th := s.cfg.Thresholds
	phase := routingv1.AnomalyPhase_ANOMALY_PHASE_ENDED
	if tr.started {
		phase = routingv1.AnomalyPhase_ANOMALY_PHASE_STARTED
	}
	a := &routingv1.Anomaly{
		AnomalyId:  anomalyID(kindVisibilityLoss, tr.prefix, tr.startedAt),
		Kind:       routingv1.AnomalyKind_ANOMALY_KIND_VISIBILITY_LOSS,
		Phase:      phase,
		Prefix:     tr.prefix.String(),
		OriginAsn:  tr.origin,
		StartedAt:  timestamppb.New(time.Unix(0, tr.startedAt)),
		ObservedAt: timestamppb.New(time.Unix(0, tr.observed)),
		Evidence: &routingv1.Anomaly_Visibility{Visibility: &routingv1.VisibilityEvidence{
			BaselinePeers: uint32(tr.baseline), VisiblePeers: uint32(tr.visible), //nolint:gosec // peer counts
		}},
		Provenance: &routingv1.Provenance{
			SnapshotTime:     timestamppb.New(st.snapshotTime),
			RuleVersion:      ruleVersion,
			MinBaselinePeers: uint32(th.MinBaselinePeers), //nolint:gosec // validated positive
			LossRatio:        th.LossRatio,
			RecoveryRatio:    th.RecoveryRatio,
			HoldSeconds:      uint32(th.Hold.Seconds()),
			WarmingUp:        st.warming,
			SourcePartition:  src.Partition,
			SourceOffset:     src.Offset,
		},
	}
	value, err := proto.Marshal(a)
	if err != nil {
		s.log.Error("marshal anomaly", "error", err)
		return
	}
	s.prod.Produce(ctx, kafka.Record{
		Key:     []byte(strconv.FormatUint(uint64(tr.origin), 10)),
		Value:   value,
		Headers: []kafka.Header{{Key: "schema", Value: schemaAnomaly}},
	}, s.onDelivery)
	s.metrics.Anomalies.WithLabelValues(map[bool]string{true: "started", false: "ended"}[tr.started]).Inc()
	s.log.Info("anomaly", "phase", phase.String(), "prefix", a.GetPrefix(), "origin_asn", tr.origin,
		"baseline_peers", tr.baseline, "visible_peers", tr.visible, "started_at", a.GetStartedAt().AsTime(), "warming_up", st.warming)
}

func (s *Service) onDelivery(err error) {
	if err == nil {
		return
	}
	s.deliveryMu.Lock()
	defer s.deliveryMu.Unlock()
	if s.deliveryErr == nil {
		s.deliveryErr = err
	}
}

// Flush implements kafka.Handler.
func (s *Service) Flush(ctx context.Context) error {
	if err := s.prod.Flush(ctx); err != nil {
		return err
	}
	s.deliveryMu.Lock()
	defer s.deliveryMu.Unlock()
	err := s.deliveryErr
	s.deliveryErr = nil
	if err != nil {
		return fmt.Errorf("anomaly delivery failed: %w", err)
	}
	return nil
}

func (s *Service) stillOwned(parts []int32) []int32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := parts[:0:0]
	for _, p := range parts {
		if _, ok := s.owned[p]; ok {
			out = append(out, p)
		}
	}
	return out
}

func (s *Service) updateGauges() {
	s.mu.Lock()
	defer s.mu.Unlock()
	var loading, warming, exact, prefixes, open int
	var oldest int64
	for _, o := range s.owned {
		o.mu.Lock()
		if st := o.state; st == nil {
			loading++
		} else {
			if st.warming {
				warming++
			} else {
				exact++
			}
			prefixes += len(st.prefixes)
			open += st.openAnomalies()
			if st.watermark > 0 && (oldest == 0 || st.watermark < oldest) {
				oldest = st.watermark
			}
		}
		o.mu.Unlock()
	}
	s.metrics.Partitions.WithLabelValues("loading").Set(float64(loading))
	s.metrics.Partitions.WithLabelValues("warming_up").Set(float64(warming))
	s.metrics.Partitions.WithLabelValues("exact").Set(float64(exact))
	s.metrics.Prefixes.Set(float64(prefixes))
	s.metrics.OpenAnomalies.Set(float64(open))
	if oldest > 0 {
		s.metrics.EventLag.Set(time.Since(time.Unix(0, oldest)).Seconds())
	}
}
