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
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/prefixtable"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

const (
	schemaAnomaly     = "routing.v1.Anomaly"
	schemaNetworkSize = "routing.v1.NetworkSize"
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
	SaveCovering(ctx context.Context, snapshotTime time.Time, data []byte) error
	LoadCovering(ctx context.Context) (*prefixtable.Table[coverEntry], time.Time, bool, error)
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
	rpki       *RPKI
	archive    *ris.UpdateFiles // fills the gap before Kafka's oldest record; nil: disabled

	sizesTopic      string
	sizesPartitions int
	metrics         *Metrics
	log             *slog.Logger

	mu       sync.Mutex
	started  time.Time
	assigned bool // partitions have been assigned at least once
	owned    map[int32]*owned
	pending  []int32       // assigned partitions waiting to be loaded
	wake     chan struct{} // signals Run that pending is not empty

	deliveryMu  sync.Mutex
	deliveryErr error
}

// NewService creates a service; SetControl must be called before Run.
func NewService(cfg Config, partitions int, prod Producer, store Checkpointer, snaps SnapshotSource, m *Metrics, log *slog.Logger) *Service {
	return &Service{
		cfg: cfg, partitions: partitions, prod: prod, store: store, snapshots: snaps, metrics: m, log: log,
		owned: make(map[int32]*owned), wake: make(chan struct{}, 1), started: time.Now(),
	}
}

// idleGrace is how long an instance that has received no partitions — possible
// when there are more instances than partitions — waits before reporting ready.
const idleGrace = time.Minute

// SetRPKI connects the RPKI validator client; without it origins are validated as unknown.
func (s *Service) SetRPKI(r *RPKI) { s.rpki = r }

// SetControl connects the consumer, which is created after the service.
func (s *Service) SetControl(c PartitionControl) { s.control = c }

// Assigned implements kafka.AssignmentHandler.
func (s *Service) Assigned(parts []int32) {
	s.mu.Lock()
	s.assigned = true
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

// Positions returns, for each partition this instance owns and has loaded, the
// next offset of the input topic it will apply. The detector keeps its positions
// in its checkpoints, not in Kafka, so its lag is measured from these.
func (s *Service) Positions() map[int32]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	positions := make(map[int32]int64, len(s.owned))
	for p, o := range s.owned {
		o.mu.Lock()
		if o.state != nil {
			positions[p] = o.state.offset
		}
		o.mu.Unlock()
	}
	return positions
}

// Ready reports whether partitions have been assigned and every owned partition
// has its state loaded.
func (s *Service) Ready(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.assigned && time.Since(s.started) < idleGrace {
		return fmt.Errorf("waiting for partition assignment")
	}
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
			continue
		}
		need = append(need, p)
	}
	// Checkpointed partitions also need the covering table of the same snapshot.
	if len(ready) > 0 {
		covering, snap, ok, err := s.store.LoadCovering(ctx)
		if err != nil {
			s.log.Warn("covering table unreadable; rebuilding from snapshot", "error", err)
		}
		for p, st := range ready {
			if !ok || !snap.Equal(st.snapshotTime) {
				delete(ready, p)
				need = append(need, p)
				continue
			}
			st.covering = covering
		}
		s.metrics.Checkpoints.WithLabelValues("checkpoint").Add(float64(len(ready)))
		if len(ready) > 0 {
			s.metrics.SnapshotTime.Set(float64(snap.Unix()))
		}
		// Republish sizes: the compacted topic may have been recreated, and it is
		// cheap (one record per network and partition, compacted to the latest).
		s.publishNetworkSizes(ctx, ready)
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
	s.install(ctx, ready)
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
		// the changes in between until the next snapshot — unless the gap is
		// filled from the RIS archive below.
		st.warming = at[p] == starts[p] && starts[p] > 0
	}
	if s.archive != nil {
		// Filled from the archive, the state is exact: anomalies found while
		// filling are not flagged as warming up.
		gap := map[int32]bool{}
		for p, st := range b.states {
			gap[p], st.warming = st.warming, false
		}
		resume, err := s.fillGap(ctx, b.states, b.snapshotTime)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			s.log.Warn("filling the gap from the RIS archive failed; partitions warm up until the next snapshot", "error", err)
			for p, st := range b.states {
				st.warming = gap[p]
			}
		}
		for p, off := range resume {
			b.states[p].offset = off
		}
	}
	s.publishNetworkSizes(ctx, b.states)
	if data, err := encodeCovering(b.covering, b.snapshotTime); err != nil {
		s.log.Error("encoding covering table failed", "error", err)
	} else if err := s.store.SaveCovering(ctx, b.snapshotTime, data); err != nil {
		s.log.Error("saving covering table failed; restarts will rebuild from the snapshot", "error", err)
	}
	s.metrics.BuildSeconds.Observe(time.Since(started).Seconds())
	s.metrics.SnapshotTime.Set(float64(b.snapshotTime.Unix()))
	s.log.Info("state built from snapshot", "partitions", parts, "snapshot_time", b.snapshotTime,
		"full_table_peers", b.peers, "duration", time.Since(started).Round(time.Second).String())
	return b.states, nil
}

// SetNetworkSizes enables publishing per-network prefix counts to the given
// log-compacted topic with the given number of partitions.
func (s *Service) SetNetworkSizes(topic string, partitions int) {
	s.sizesTopic, s.sizesPartitions = topic, partitions
}

// publishNetworkSizes publishes, for each partition built or loaded,
// how many judgeable prefixes (seen by at least MinBaselinePeers full-table peers)
// each network originates. Records are keyed "<asn>/<partition>" so compaction
// keeps the latest count per network and partition, and placed in the partition
// of "<asn>" — the same as the network's anomalies — so a correlator instance
// finds its networks' sizes next to their anomalies.
func (s *Service) publishNetworkSizes(ctx context.Context, states map[int32]*partitionState) {
	if s.sizesPartitions == 0 || len(states) == 0 {
		return
	}
	records := 0
	for p, st := range states {
		snap := timestamppb.New(st.snapshotTime)
		counts := map[uint32]uint32{}
		for id := range st.prefixes {
			if st.origin[id] != 0 && st.baseline(uint32(id)).andCount(st.up) >= s.cfg.Thresholds.MinBaselinePeers { //nolint:gosec // id < len
				counts[st.origin[id]]++
			}
		}
		for asn, n := range counts {
			value, err := proto.Marshal(&routingv1.NetworkSize{Asn: asn, DetectorPartition: p, Prefixes: n, SnapshotTime: snap})
			if err != nil {
				s.log.Error("marshal network size", "error", err)
				return
			}
			asnKey := strconv.FormatUint(uint64(asn), 10)
			s.prod.Produce(ctx, kafka.Record{
				Topic:     s.sizesTopic,
				Key:       []byte(asnKey + "/" + strconv.Itoa(int(p))),
				Value:     value,
				Headers:   []kafka.Header{{Key: "schema", Value: schemaNetworkSize}},
				Partition: kafka.PartitionForKey([]byte(asnKey), s.sizesPartitions), ExplicitPartition: true,
			}, s.onDelivery)
			records++
		}
	}
	s.log.Info("network sizes published", "records", records, "partitions", len(states))
}

// carryOver copies open anomalies (status, timing and baseline) from old to new,
// so a baseline taken from a snapshot during an outage does not hide it — except
// anomalies open for at least th.NewNormalAfter whose situation the new snapshot
// confirms (the prefix is not announced, or the new origin is now expected). Those
// are returned as ended with resolution "new normal" instead of staying open forever.
func carryOver(old, st *partitionState, th Thresholds) []transition {
	var ended []transition
	aged := func(started int64) bool {
		return th.NewNormalAfter > 0 && old.watermark-started >= th.NewNormalAfter.Nanoseconds()
	}
	for id := range old.watch {
		s := old.status[id]
		if s != statusLost && s != statusRecovering {
			continue
		}
		if aged(old.startedAt[id]) {
			nid, ok := st.index[old.prefixes[id]]
			if !ok || st.baseline(nid).andCount(st.up) < th.MinBaselinePeers {
				ended = append(ended, transition{
					kind: kindVisibility, prefix: old.prefixes[id], origin: old.origin[id],
					startedAt: old.startedAt[id], observed: old.watermark, newNormal: true,
					baseline: old.baseline(id).andCount(old.up), visible: old.now(id).andCount(old.up),
				})
				continue
			}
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
	for a, id := range old.altWatch {
		if a.status != statusLost && a.status != statusRecovering {
			continue
		}
		if nid, ok := st.index[old.prefixes[id]]; ok && aged(a.startedAt) && st.expected(nid, a.asn) {
			tr := transition{
				kind: kindOrigin, prefix: old.prefixes[id], origin: old.origin[id], newOrigin: a.asn,
				startedAt: a.startedAt, observed: old.watermark, newNormal: true, inPath: a.inPath,
				visible: a.peers.andCount(old.up), baseline: old.considered(id),
			}
			if c, sub := old.cover[id]; sub {
				tr.kind, tr.covering = kindSubprefix, c
			}
			ended = append(ended, tr)
			continue
		}
		nid := st.lookupOrAdd(old.prefixes[id])
		if st.origin[nid] == 0 {
			st.origin[nid] = old.origin[id]
		}
		if c, ok := old.cover[id]; ok {
			st.cover[nid] = c
		}
		na := &altOrigin{asn: a.asn, inPath: a.inPath, status: a.status, since: a.since, startedAt: a.startedAt, peers: make(bitset, st.words)}
		for i, k := range old.peers.keys {
			if a.peers.has(i) {
				if j, ok := st.peers.index[k]; ok {
					na.peers.set(j)
				}
			}
		}
		st.alt[nid] = append(st.alt[nid], na)
		st.altWatch[na] = nid
	}
	return ended
}

// install makes loaded states live, carrying over open anomalies from any state
// they replace (publishing the ones that became the new normal), and resumes
// their partitions.
func (s *Service) install(ctx context.Context, states map[int32]*partitionState) {
	offsets := map[int32]int64{}
	r := s.rules()
	s.mu.Lock()
	for p, st := range states {
		o := s.owned[p]
		if o == nil {
			continue // revoked while loading
		}
		o.mu.Lock()
		if o.state != nil {
			ended := carryOver(o.state, st, r.th)
			for _, tr := range ended {
				s.publish(ctx, st, tr, kafka.Message{Partition: p, Offset: st.offset}, r)
			}
			if len(ended) > 0 {
				s.log.Info("long-open anomalies ended as the new normal", "partition", p, "count", len(ended))
			}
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
	s.install(ctx, states)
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
	r := s.rules()
	for _, m := range msgs {
		if m.Offset < st.offset {
			continue
		}
		s.apply(ctx, st, m, r)
		st.offset = m.Offset + 1
	}
	return nil
}

// rules returns the thresholds and the RPKI records current right now.
func (s *Service) rules() rules {
	r := rules{th: s.cfg.Thresholds, onSuppress: func(rpkiValid bool) {
		reason := "expected_origin_in_path"
		if rpkiValid {
			reason = "rpki_valid"
		}
		s.metrics.Suppressed.WithLabelValues(reason).Inc()
	}}
	if s.rpki != nil {
		r.vrps = s.rpki.records()
	}
	return r
}

func (s *Service) apply(ctx context.Context, st *partitionState, m kafka.Message, r rules) {
	var ev routingv1.RoutingEvent
	if err := proto.Unmarshal(m.Value, &ev); err != nil {
		s.metrics.Events.WithLabelValues("invalid").Inc()
		return
	}
	s.applyEvent(ctx, st, &ev, m, r)
}

// applyEvent applies one routing event, from Kafka or the RIS archive; src is
// recorded as the anomalies' provenance.
func (s *Service) applyEvent(ctx context.Context, st *partitionState, ev *routingv1.RoutingEvent, m kafka.Message, r rules) {
	addr, err := netip.ParseAddr(ev.GetPeer())
	if err != nil {
		s.metrics.Events.WithLabelValues("invalid").Inc()
		return
	}
	peer := peerKey{Collector: collectorName(ev.GetCollector()), Addr: addr}
	t := ev.GetEventTime().AsTime().UnixNano()
	emit := func(tr transition) { s.publish(ctx, st, tr, m, r) }
	// First let every hold that ended before this event take effect, at the moment
	// it ended, then apply the event.
	st.advance(t, r, emit)

	if ps := ev.GetPeerState(); ps != nil {
		if ps.GetState() == routingv1.PeerState_PEER_STATE_DOWN {
			st.peerDown(peer)
			s.metrics.Events.WithLabelValues("peer_down").Inc()
		} else {
			st.peerUp(peer)
			s.metrics.Events.WithLabelValues("peer_up").Inc()
		}
		st.reevaluate(t, r, emit) // the session change alters many prefixes' peer counts
		return
	}
	rc := ev.GetRoute()
	prefix, err := netip.ParsePrefix(rc.GetPrefix())
	if err != nil {
		s.metrics.Events.WithLabelValues("invalid").Inc()
		return
	}
	if rc.GetAction() == routingv1.Action_ACTION_WITHDRAW {
		s.metrics.Events.WithLabelValues("withdraw").Inc()
		for _, tr := range st.withdraw(prefix, peer, t, r) {
			s.publish(ctx, st, tr, m, r)
		}
		return
	}
	s.metrics.Events.WithLabelValues("announce").Inc()
	for _, tr := range st.announce(prefix, peer, rc.GetOriginAsn(), rc.GetAsPath(), t, r) {
		s.publish(ctx, st, tr, m, r)
	}
}

var (
	kindToProto = map[anomalyKind]routingv1.AnomalyKind{
		kindVisibility: routingv1.AnomalyKind_ANOMALY_KIND_VISIBILITY_LOSS,
		kindOrigin:     routingv1.AnomalyKind_ANOMALY_KIND_ORIGIN_CHANGE,
		kindSubprefix:  routingv1.AnomalyKind_ANOMALY_KIND_SUBPREFIX_ORIGIN,
	}
	rpkiToProto = map[rpkiState]routingv1.RpkiState{
		rpkiUnknown:  routingv1.RpkiState_RPKI_STATE_UNKNOWN,
		rpkiValid:    routingv1.RpkiState_RPKI_STATE_VALID,
		rpkiInvalid:  routingv1.RpkiState_RPKI_STATE_INVALID,
		rpkiNotFound: routingv1.RpkiState_RPKI_STATE_NOT_FOUND,
	}
)

// publish produces one anomaly record, keyed by the expected origin network — the
// network affected — so all anomalies of a network reach the same correlator
// instance.
func (s *Service) publish(ctx context.Context, st *partitionState, tr transition, src kafka.Message, r rules) {
	th := r.th
	phase := routingv1.AnomalyPhase_ANOMALY_PHASE_ENDED
	resolution := routingv1.Resolution_RESOLUTION_RECOVERED
	switch {
	case tr.started:
		phase, resolution = routingv1.AnomalyPhase_ANOMALY_PHASE_STARTED, routingv1.Resolution_RESOLUTION_UNSPECIFIED
	case tr.newNormal:
		resolution = routingv1.Resolution_RESOLUTION_NEW_NORMAL
	}
	a := &routingv1.Anomaly{
		AnomalyId:  tr.id(),
		Kind:       kindToProto[tr.kind],
		Phase:      phase,
		Resolution: resolution,
		Prefix:     tr.prefix.String(),
		OriginAsn:  tr.origin,
		StartedAt:  timestamppb.New(time.Unix(0, tr.startedAt)),
		ObservedAt: timestamppb.New(time.Unix(0, tr.observed)),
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
			OriginMinPeers:   uint32(th.OriginMinPeers), //nolint:gosec // validated positive
			OriginShare:      th.OriginShare,
		},
	}
	if r.vrps != nil {
		a.Provenance.RpkiDataTime = timestamppb.New(r.vrps.generated)
	}
	if tr.kind == kindVisibility {
		a.Evidence = &routingv1.Anomaly_Visibility{Visibility: &routingv1.VisibilityEvidence{
			BaselinePeers: uint32(tr.baseline), VisiblePeers: uint32(tr.visible), //nolint:gosec // peer counts
		}}
	} else {
		ev := &routingv1.OriginEvidence{
			ExpectedOrigin: tr.origin, NewOrigin: tr.newOrigin,
			PeersWithNewOrigin: uint32(tr.visible), PeersConsidered: uint32(tr.baseline), //nolint:gosec // peer counts
			Rpki: rpkiToProto[tr.rpki], ExpectedOriginInPath: tr.inPath,
		}
		if tr.covering.IsValid() {
			ev.CoveringPrefix = tr.covering.String()
		}
		a.Evidence = &routingv1.Anomaly_Origin{Origin: ev}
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
	s.metrics.Anomalies.WithLabelValues(tr.kind.String(), map[bool]string{true: "started", false: "ended"}[tr.started]).Inc()
	attrs := []any{"kind", tr.kind.String(), "phase", phase.String(), "prefix", a.GetPrefix(), "origin_asn", tr.origin,
		"started_at", a.GetStartedAt().AsTime(), "warming_up", st.warming}
	if tr.kind == kindVisibility {
		attrs = append(attrs, "baseline_peers", tr.baseline, "visible_peers", tr.visible)
	} else {
		attrs = append(attrs, "new_origin", tr.newOrigin, "peers_with_new_origin", tr.visible,
			"peers_considered", tr.baseline, "rpki", a.GetOrigin().GetRpki().String(), "covering_prefix", a.GetOrigin().GetCoveringPrefix())
	}
	s.log.Info("anomaly", attrs...)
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
	var loading, warming, exact, prefixes, open, peers int
	var oldest int64
	for _, o := range s.owned {
		o.mu.Lock()
		if st := o.state; st == nil {
			loading++
		} else {
			peers = max(peers, len(st.peers.keys)) // the same peer table in every partition
			if st.warming {
				warming++
			} else {
				exact++
			}
			prefixes += len(st.prefixes)
			open += st.openAnomalies() + st.openOriginAnomalies()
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
	s.metrics.Peers.Set(float64(peers))
	s.metrics.OpenAnomalies.Set(float64(open))
	if oldest > 0 {
		s.metrics.EventLag.Set(time.Since(time.Unix(0, oldest)).Seconds())
	}
}
