package detector

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt/mrttest"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/prefixtable"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

var snapTime = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

// writeSnapshots writes two collectors' snapshots: 12 full-table peers per
// collector that see every prefix, plus one partial peer that sees one prefix.
func writeSnapshots(t *testing.T, prefixes []netip.Prefix) []SnapshotFile {
	t.Helper()
	dir := t.TempDir()
	var files []SnapshotFile
	for c, name := range []string{"rrc00", "rrc01"} {
		var addrs []netip.Addr
		var asns []uint32
		for i := range 13 {
			addrs = append(addrs, netip.AddrFrom4([4]byte{192, 0, byte(c), byte(i + 1)}))
			asns = append(asns, uint32(64496+i)) //nolint:gosec // test data
		}
		var ribs []mrttest.RIB
		for n, p := range prefixes {
			rib := mrttest.RIB{Prefix: p}
			for i := range 12 {
				rib.Routes = append(rib.Routes, mrttest.Route{Peer: uint16(i), Path: []uint32{asns[i], 64500}}) //nolint:gosec // test data
			}
			if n == 0 {
				rib.Routes = append(rib.Routes, mrttest.Route{Peer: 12, Path: []uint32{asns[12], 64500}})
			}
			ribs = append(ribs, rib)
		}
		path := filepath.Join(dir, name+"-bview.gz")
		if err := os.WriteFile(path, mrttest.Gzip(mrttest.Snapshot(snapTime, addrs, asns, ribs, mrttest.Options{})), 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, SnapshotFile{collector: name, path: path})
	}
	return files
}

func testPrefixes(n int) []netip.Prefix {
	out := make([]netip.Prefix, n)
	for i := range out {
		out[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i), 0}), 24)
	}
	return out
}

func TestBuildPartitionsFromSnapshots(t *testing.T) {
	prefixes := testPrefixes(40)
	files := writeSnapshots(t, prefixes)
	b, err := buildPartitions(context.Background(), files, []int32{0, 2}, 3, 0.9, 2)
	if err != nil {
		t.Fatalf("buildPartitions() error: %v", err)
	}
	if b.peers != 24 || !b.snapshotTime.Equal(snapTime) {
		t.Fatalf("got %d full-table peers at %v; want 24 (the partial peers excluded)", b.peers, b.snapshotTime)
	}
	total := 0
	for p, st := range b.states {
		for _, prefix := range st.prefixes {
			key := []byte(prefix.String())
			if kafka.PartitionForKey(key, 3) != p {
				t.Errorf("prefix %s placed in partition %d", prefix, p)
			}
			id := st.index[prefix]
			if got := st.baseline(id).andCount(st.up); got != 24 || st.origin[id] != 64500 {
				t.Errorf("%s: baseline %d peers, origin %d; want 24 and 64500", prefix, got, st.origin[id])
			}
		}
		total += len(st.prefixes)
	}
	if _, ok := b.states[1]; ok || total == 0 || total >= len(prefixes) {
		t.Errorf("want only partitions 0 and 2 (a share of %d prefixes), got %d prefixes in %d partitions", len(prefixes), total, len(b.states))
	}
}

func TestCheckpointRoundTrip(t *testing.T) {
	p, keys, prefix := newTestState(20)
	p.offset, p.warming = 12345, true
	for i := range 15 {
		p.withdraw(prefix, keys[i], at(0), testRules)
	}
	p.advance(at(120), testRules, func(transition) {})
	p.peerDown(keys[19])

	data, err := encodeCheckpoint(Checkpoint{partitions: 6, state: p})
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeCheckpoint(data)
	if err != nil {
		t.Fatalf("decodeCheckpoint() error: %v", err)
	}
	q := c.state
	if c.partitions != 6 || q.offset != 12345 || !q.warming || q.watermark != p.watermark || !q.snapshotTime.Equal(p.snapshotTime) {
		t.Fatalf("header mismatch: %+v", q)
	}
	id := q.index[prefix]
	// Peers 15–19 still saw the prefix; peer 19 then went down.
	if q.status[id] != statusLost || q.startedAt[id] != at(0) || q.up.has(19) || q.now(id).andCount(q.up) != 4 ||
		q.baseline(id).andCount(q.up) != 19 || len(q.watch) != 1 || q.origin[id] != 64500 {
		t.Fatalf("state mismatch after round trip")
	}
	if _, err := decodeCheckpoint(data[:len(data)/2]); err == nil {
		t.Error("truncated checkpoint accepted")
	}
}

// fakes for the service

type fakeControl struct {
	mu      sync.Mutex
	resumed map[int32]int64
	offsets map[int64]map[int32]int64 // by timestamp argument
}

func (f *fakeControl) ResumeAt(_ string, offsets map[int32]int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	maps.Copy(f.resumed, offsets)
}
func (f *fakeControl) Pause(string, []int32) {}
func (f *fakeControl) ListOffsets(_ context.Context, _ string, parts []int32, millis int64) (map[int32]int64, error) {
	out := map[int32]int64{}
	for _, p := range parts {
		if m, ok := f.offsets[millis]; ok {
			out[p] = m[p]
		}
	}
	return out, nil
}

type fakeProducer struct {
	mu      sync.Mutex
	records []kafka.Record
}

func (f *fakeProducer) Produce(_ context.Context, rec kafka.Record, done func(error)) {
	f.mu.Lock()
	f.records = append(f.records, rec)
	f.mu.Unlock()
	done(nil)
}
func (f *fakeProducer) Flush(context.Context) error { return nil }

type memStore struct {
	mu   sync.Mutex
	data map[int32][]byte
}

func (m *memStore) SaveCovering(ctx context.Context, snapshotTime time.Time, data []byte) error {
	return m.Save(ctx, coveringPartition, 0, snapshotTime, data)
}

func (m *memStore) LoadCovering(context.Context) (*prefixtable.Table[coverEntry], time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.data[coveringPartition]
	if !ok {
		return nil, time.Time{}, false, nil
	}
	t, snap, err := decodeCovering(data)
	return t, snap, err == nil, err
}

func (m *memStore) Save(_ context.Context, p int32, _ int64, _ time.Time, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[p] = data
	return nil
}
func (m *memStore) Load(_ context.Context, p int32) (Checkpoint, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.data[p]
	if !ok {
		return Checkpoint{}, false, nil
	}
	c, err := decodeCheckpoint(data)
	return c, err == nil, err
}

type staticSnapshots struct{ files []SnapshotFile }

func (s staticSnapshots) Sync(context.Context) ([]SnapshotFile, bool, error) {
	return s.files, false, nil
}

func routeEvent(t *testing.T, action routingv1.Action, collector string, peer int, prefix netip.Prefix, at time.Time) []byte {
	t.Helper()
	c := map[string]byte{"rrc00": 0, "rrc01": 1}[collector]
	b, err := proto.Marshal(&routingv1.RoutingEvent{
		Collector: collector + ".ripe.net", Peer: netip.AddrFrom4([4]byte{192, 0, c, byte(peer + 1)}).String(),
		EventTime: timestamppb.New(at),
		Payload:   &routingv1.RoutingEvent_Route{Route: &routingv1.RouteChange{Action: action, Prefix: prefix.String(), OriginAsn: 64500}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestServiceDetectsLossAndResumesFromCheckpoint(t *testing.T) {
	prefixes := testPrefixes(30)
	files := writeSnapshots(t, prefixes)
	cfg := Config{InputTopic: "routing.normalized", FullTableRatio: 0.9, BuildWorkers: 2, ShutdownTimeout: time.Second,
		Thresholds: Thresholds{MinBaselinePeers: 10, LossRatio: 0.5, RecoveryRatio: 0.8, Hold: time.Minute}}
	control := &fakeControl{resumed: map[int32]int64{}, offsets: map[int64]map[int32]int64{
		snapTime.UnixMilli(): {0: 100}, kafka.OffsetEarliest: {0: 0},
	}}
	prod, store := &fakeProducer{}, &memStore{data: map[int32][]byte{}}
	var metrics *Metrics
	newSvc := func() *Service {
		metrics = NewMetrics(prometheus.NewRegistry())
		svc := NewService(cfg, 1, prod, store, staticSnapshots{files}, metrics, slog.New(slog.NewTextHandler(io.Discard, nil)))
		svc.SetControl(control)
		return svc
	}
	ctx := context.Background()

	// First start: no checkpoint, so the partition is built from the snapshot and
	// resumed at the offset of the snapshot time.
	svc := newSvc()
	svc.Assigned([]int32{0})
	if err := svc.load(ctx, []int32{0}); err != nil {
		t.Fatalf("load() error: %v", err)
	}
	if control.resumed[0] != 100 || svc.Ready(ctx) != nil {
		t.Fatalf("partition resumed at %d, want 100 (snapshot time)", control.resumed[0])
	}

	// 18 of 24 peers withdraw the prefix, and two minutes pass.
	prefix := prefixes[3]
	start := snapTime.Add(time.Hour)
	var msgs []kafka.Message
	for i := range 18 {
		collector := []string{"rrc00", "rrc01"}[i%2]
		msgs = append(msgs, kafka.Message{Partition: 0, Offset: int64(100 + i), Value: routeEvent(t, routingv1.Action_ACTION_WITHDRAW, collector, i/2, prefix, start)})
	}
	msgs = append(msgs, kafka.Message{Partition: 0, Offset: 118, Value: routeEvent(t, routingv1.Action_ACTION_ANNOUNCE, "rrc00", 0, prefixes[5], start.Add(2*time.Minute))})
	msgs = append(msgs, kafka.Message{Partition: 0, Offset: 99, Value: []byte("before the start offset: ignored")})
	if err := svc.HandlePartition(ctx, msgs); err != nil {
		t.Fatal(err)
	}
	if len(prod.records) != 1 {
		t.Fatalf("got %d anomaly records, want 1", len(prod.records))
	}
	var a routingv1.Anomaly
	if err := proto.Unmarshal(prod.records[0].Value, &a); err != nil {
		t.Fatal(err)
	}
	if a.GetPhase() != routingv1.AnomalyPhase_ANOMALY_PHASE_STARTED || a.GetPrefix() != prefix.String() || a.GetOriginAsn() != 64500 ||
		a.GetVisibility().GetBaselinePeers() != 24 || a.GetVisibility().GetVisiblePeers() != 6 ||
		!a.GetStartedAt().AsTime().Equal(start) || string(prod.records[0].Key) != "64500" ||
		a.GetProvenance().GetRuleVersion() != ruleVersion || a.GetProvenance().GetWarmingUp() {
		t.Fatalf("unexpected anomaly: %v (key %s)", &a, prod.records[0].Key)
	}

	// Revoking saves a checkpoint; a new instance resumes from it instead of the snapshot.
	svc.Revoked(ctx, []int32{0}, false)
	svc2 := newSvc()
	svc2.Assigned([]int32{0})
	if err := svc2.load(ctx, []int32{0}); err != nil {
		t.Fatal(err)
	}
	if control.resumed[0] != 119 {
		t.Fatalf("resumed at %d, want 119 (after the last applied event)", control.resumed[0])
	}
	if got := svc2.Positions(); len(got) != 1 || got[0] != 119 {
		t.Fatalf("Positions() = %v, want partition 0 at 119", got)
	}
	if got := testutil.ToFloat64(metrics.SnapshotTime); got != float64(snapTime.Unix()) {
		t.Fatalf("snapshot time after restoring a checkpoint = %v, want the checkpoint's snapshot %d", got, snapTime.Unix())
	}
	// The open anomaly survived: recovery produces ENDED with the same ID.
	var rec []kafka.Message
	for i := range 18 {
		collector := []string{"rrc00", "rrc01"}[i%2]
		rec = append(rec, kafka.Message{Partition: 0, Offset: int64(119 + i), Value: routeEvent(t, routingv1.Action_ACTION_ANNOUNCE, collector, i/2, prefix, start.Add(10*time.Minute))})
	}
	rec = append(rec, kafka.Message{Partition: 0, Offset: 137, Value: routeEvent(t, routingv1.Action_ACTION_ANNOUNCE, "rrc00", 0, prefixes[5], start.Add(12*time.Minute))})
	if err := svc2.HandlePartition(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if len(prod.records) != 2 {
		t.Fatalf("got %d records, want STARTED and ENDED", len(prod.records))
	}
	var end routingv1.Anomaly
	_ = proto.Unmarshal(prod.records[1].Value, &end)
	if end.GetPhase() != routingv1.AnomalyPhase_ANOMALY_PHASE_ENDED || end.GetAnomalyId() != a.GetAnomalyId() {
		t.Fatalf("want ENDED with the same anomaly ID, got %v", &end)
	}
}

func TestServiceMarksWarmingWhenKafkaLacksHistory(t *testing.T) {
	files := writeSnapshots(t, testPrefixes(5))
	cfg := Config{InputTopic: "routing.normalized", FullTableRatio: 0.9, BuildWorkers: 1, ShutdownTimeout: time.Second,
		Thresholds: testThresholds}
	// The snapshot is older than anything Kafka still holds: the offset for the
	// snapshot time is the earliest retained offset, and earlier data was deleted.
	control := &fakeControl{resumed: map[int32]int64{}, offsets: map[int64]map[int32]int64{
		snapTime.UnixMilli(): {0: 5000}, kafka.OffsetEarliest: {0: 5000},
	}}
	svc := NewService(cfg, 1, &fakeProducer{}, &memStore{data: map[int32][]byte{}}, staticSnapshots{files}, NewMetrics(prometheus.NewRegistry()), slog.New(slog.NewTextHandler(io.Discard, nil)))
	svc.SetControl(control)
	svc.Assigned([]int32{0})
	if err := svc.load(context.Background(), []int32{0}); err != nil {
		t.Fatal(err)
	}
	if st := svc.owned[0].state; st == nil || !st.warming {
		t.Fatalf("want a warming-up state, got %+v", st)
	}
}

func TestNotReadyBeforeAssignment(t *testing.T) {
	svc := NewService(Config{}, 1, &fakeProducer{}, &memStore{data: map[int32][]byte{}}, staticSnapshots{}, NewMetrics(prometheus.NewRegistry()), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if svc.Ready(context.Background()) == nil {
		t.Fatal("ready before any partition was assigned")
	}
	svc.Assigned([]int32{0})
	if svc.Ready(context.Background()) == nil {
		t.Fatal("ready while the assigned partition is still loading")
	}
}

func TestServicePublishesNetworkSizes(t *testing.T) {
	prefixes := testPrefixes(30)
	cfg := Config{InputTopic: "routing.normalized", FullTableRatio: 0.9, BuildWorkers: 2, ShutdownTimeout: time.Second, Thresholds: testThresholds}
	control := &fakeControl{resumed: map[int32]int64{}, offsets: map[int64]map[int32]int64{}}
	prod := &fakeProducer{}
	svc := NewService(cfg, 2, prod, &memStore{data: map[int32][]byte{}}, staticSnapshots{writeSnapshots(t, prefixes)},
		NewMetrics(prometheus.NewRegistry()), slog.New(slog.NewTextHandler(io.Discard, nil)))
	svc.SetControl(control)
	svc.SetNetworkSizes("routing.network-sizes", 6)
	svc.Assigned([]int32{0, 1})
	if err := svc.load(context.Background(), []int32{0, 1}); err != nil {
		t.Fatal(err)
	}
	total := uint32(0)
	for _, rec := range prod.records {
		var n routingv1.NetworkSize
		if err := proto.Unmarshal(rec.Value, &n); err != nil || rec.Topic != "routing.network-sizes" {
			t.Fatalf("unexpected record %+v (%v)", rec, err)
		}
		if n.GetAsn() != 64500 || string(rec.Key) != fmt.Sprintf("64500/%d", n.GetDetectorPartition()) ||
			!rec.ExplicitPartition || rec.Partition != kafka.PartitionForKey([]byte("64500"), 6) || !n.GetSnapshotTime().AsTime().Equal(snapTime) {
			t.Fatalf("unexpected network size %v key %s partition %d", &n, rec.Key, rec.Partition)
		}
		total += n.GetPrefixes()
	}
	if len(prod.records) != 2 || total != 30 {
		t.Fatalf("got %d records summing to %d prefixes; want one per detector partition summing to 30", len(prod.records), total)
	}
}

func TestLongOpenAnomaliesEndAsNewNormal(t *testing.T) {
	th := testThresholds
	th.NewNormalAfter = 24 * time.Hour
	old, keys, prefix := newTestState(20)
	for i := range 20 {
		old.withdraw(prefix, keys[i], at(0), rules{th: th})
	}
	old.advance(at(60), rules{th: th}, func(transition) {})
	gone := netip.MustParsePrefix("198.51.100.0/24")
	for i := range 20 {
		old.addSnapshotRoute(gone, i, 64501)
		old.withdraw(gone, keys[i], at(0), rules{th: th})
	}
	old.advance(at(86_400), rules{th: th}, func(transition) {}) // a day later

	// The new snapshot still has the first prefix (an outage that is merely long)
	// but no longer the second (withdrawn for good).
	fresh := newPartitionState(0, old.peers, time.Unix(0, at(86_400)))
	for i := range 20 {
		fresh.addSnapshotRoute(prefix, i, 64500)
	}
	ended := carryOver(old, fresh, th)
	if len(ended) != 1 || ended[0].prefix != gone || !ended[0].newNormal || ended[0].started {
		t.Fatalf("want only the withdrawn prefix ended as new normal, got %+v", ended)
	}
	if fresh.status[fresh.index[prefix]] != statusLost {
		t.Error("an open anomaly still visible in the snapshot must be carried over")
	}
	if _, ok := fresh.index[gone]; ok {
		t.Error("the ended anomaly must not be carried into the new state")
	}

	// Younger than the limit: carried over even though the snapshot lacks it.
	young := carryOver(old, newPartitionState(0, old.peers, time.Unix(0, 0)), Thresholds{MinBaselinePeers: 10, NewNormalAfter: 48 * time.Hour})
	if len(young) != 0 {
		t.Fatalf("anomalies younger than the limit ended: %+v", young)
	}
}

func TestOneOversizedPeerDoesNotRedefineFullTable(t *testing.T) {
	// As in February 2008: one peer exports twice as many prefixes as everyone else.
	prefixes := testPrefixes(40)
	extra := make([]netip.Prefix, 40)
	for i := range extra {
		extra[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, byte(i), 0}), 24)
	}
	dir := t.TempDir()
	var addrs []netip.Addr
	var asns []uint32
	for i := range 13 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{192, 0, 9, byte(i + 1)}))
		asns = append(asns, uint32(64496+i)) //nolint:gosec // test data
	}
	var ribs []mrttest.RIB
	for _, p := range prefixes {
		rib := mrttest.RIB{Prefix: p}
		for i := range 13 {
			rib.Routes = append(rib.Routes, mrttest.Route{Peer: uint16(i), Path: []uint32{asns[i], 64500}}) //nolint:gosec // test data
		}
		ribs = append(ribs, rib)
	}
	for _, p := range extra { // only peer 0 has these
		ribs = append(ribs, mrttest.RIB{Prefix: p, Routes: []mrttest.Route{{Peer: 0, Path: []uint32{asns[0], 64501}}}})
	}
	path := filepath.Join(dir, "rrc00-bview.gz")
	if err := os.WriteFile(path, mrttest.Gzip(mrttest.Snapshot(snapTime, addrs, asns, ribs, mrttest.Options{})), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := buildPartitions(context.Background(), []SnapshotFile{{collector: "rrc00", path: path}}, []int32{0}, 1, 0.9, 1)
	if err != nil {
		t.Fatal(err)
	}
	if b.peers != 13 {
		t.Fatalf("got %d full-table peers; want all 13 (the oversized peer must not make the others partial)", b.peers)
	}
}

// TestAnomaliesDoNotDependOnBatchBoundaries feeds the same events in batches of
// different sizes: the anomalies — including their times — must be identical.
func TestAnomaliesDoNotDependOnBatchBoundaries(t *testing.T) {
	prefixes := testPrefixes(30)
	files := writeSnapshots(t, prefixes)
	start := snapTime.Add(time.Hour)
	// Prefixes 0-9 lose and regain most peers at varied moments; some recover just
	// before the 60-second hold ends, some just after.
	var msgs []kafka.Message
	add := func(action routingv1.Action, collector string, peer int, prefix netip.Prefix, at time.Time) {
		msgs = append(msgs, kafka.Message{Partition: 0, Offset: int64(len(msgs)), Value: routeEvent(t, action, collector, peer, prefix, at)})
	}
	for n := range 10 {
		down := start.Add(time.Duration(n*7) * time.Second)
		for i := range 20 {
			add(routingv1.Action_ACTION_WITHDRAW, []string{"rrc00", "rrc01"}[i%2], i/2, prefixes[n], down.Add(time.Duration(i)*time.Millisecond))
		}
		up := down.Add(time.Duration(55+n) * time.Second) // 55 s … 64 s later
		for i := range 20 {
			add(routingv1.Action_ACTION_ANNOUNCE, []string{"rrc00", "rrc01"}[i%2], i/2, prefixes[n], up.Add(time.Duration(i)*time.Millisecond))
		}
	}
	add(routingv1.Action_ACTION_ANNOUNCE, "rrc00", 0, prefixes[29], start.Add(10*time.Minute)) // moves time on

	run := func(batch int) []string {
		cfg := Config{InputTopic: "routing.normalized", FullTableRatio: 0.9, BuildWorkers: 1, ShutdownTimeout: time.Second, Thresholds: testThresholds}
		control := &fakeControl{resumed: map[int32]int64{}, offsets: map[int64]map[int32]int64{snapTime.UnixMilli(): {0: 0}}}
		prod := &fakeProducer{}
		svc := NewService(cfg, 1, prod, &memStore{data: map[int32][]byte{}}, staticSnapshots{files}, NewMetrics(prometheus.NewRegistry()),
			slog.New(slog.NewTextHandler(io.Discard, nil)))
		svc.SetControl(control)
		svc.Assigned([]int32{0})
		if err := svc.load(context.Background(), []int32{0}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(msgs); i += batch {
			if err := svc.HandlePartition(context.Background(), msgs[i:min(i+batch, len(msgs))]); err != nil {
				t.Fatal(err)
			}
		}
		var out []string
		for _, r := range prod.records {
			var a routingv1.Anomaly
			if proto.Unmarshal(r.Value, &a) == nil && a.GetAnomalyId() != "" {
				out = append(out, fmt.Sprintf("%s %s %s %s", a.GetPrefix(), a.GetPhase(), a.GetStartedAt().AsTime().Format("15:04:05.000"),
					a.GetObservedAt().AsTime().Format("15:04:05.000")))
			}
		}
		return out
	}
	want := run(len(msgs))
	if len(want) == 0 {
		t.Fatal("no anomalies at all; the test does not exercise the hold")
	}
	for _, batch := range []int{1, 3, 17, 64} {
		if got := run(batch); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("batches of %d gave different anomalies:\n%s\nwant:\n%s", batch, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	t.Logf("%d anomaly records, identical for every batch size", len(want))
}
