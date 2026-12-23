package detector

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

func TestPartitionOfMatchesKafkaProducer(t *testing.T) {
	// The normalizer's producer uses franz-go's default partitioner; the detector
	// must place snapshot prefixes on exactly the same partitions.
	tp := kgo.StickyKeyPartitioner(nil).ForTopic("routing.normalized")
	for i := range 5000 {
		key := []byte(fmt.Sprintf("%d.%d.%d.0/24", i%223+1, i/223%256, i%256))
		if i%3 == 0 {
			key = []byte(fmt.Sprintf("2001:db8:%x::/48", i))
		}
		for _, n := range []int{1, 3, 6, 12} {
			want := tp.Partition(&kgo.Record{Key: key}, n)
			if got := int(partitionOf(key, n)); got != want {
				t.Fatalf("partitionOf(%q, %d) = %d, kafka chose %d", key, n, got, want)
			}
		}
	}
}

func TestBitset(t *testing.T) {
	b, mask := make(bitset, words(130)), make(bitset, words(130))
	for _, i := range []int{0, 63, 64, 129} {
		b.set(i)
	}
	mask.set(63)
	mask.set(129)
	mask.set(5)
	if !b.has(64) || b.has(1) {
		t.Error("has() wrong")
	}
	if got := b.andCount(mask); got != 2 {
		t.Errorf("andCount = %d, want 2", got)
	}
	b.clear(63)
	if got := b.andCount(mask); got != 1 {
		t.Errorf("andCount after clear = %d, want 1", got)
	}
}

var (
	testThresholds = Thresholds{MinBaselinePeers: 10, LossRatio: 0.5, RecoveryRatio: 0.8, Hold: time.Minute, OriginMinPeers: 5, OriginShare: 0.2}
	testRules      = rules{th: testThresholds}
)

// newTestState returns a partition with n full-table peers (IPv4 and IPv6) that
// all see 203.0.113.0/24, originated by AS64500.
func newTestState(n int) (*partitionState, []peerKey, netip.Prefix) {
	keys := make([]peerKey, n)
	full := make([]bool, n)
	for i := range keys {
		keys[i] = peerKey{Collector: fmt.Sprintf("rrc%02d", i%3), Addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})}
		full[i] = true
	}
	p := newPartitionState(0, newPeerTable(keys, full, full), time.Unix(0, 0))
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	for i := range keys {
		p.addSnapshotRoute(prefix, i, 64500)
	}
	return p, keys, prefix
}

func at(sec int) int64 { return time.Unix(1_800_000_000+int64(sec), 0).UnixNano() }

func TestVisibilityLossStartsAfterHoldAndEndsAfterRecovery(t *testing.T) {
	p, keys, prefix := newTestState(20)

	// 12 of 20 peers withdraw: 40% visible, below 50% → pending, not yet an anomaly.
	for i := range 12 {
		if len(p.withdraw(prefix, keys[i], at(0), testRules)) > 0 {
			t.Fatal("anomaly before the hold time")
		}
	}
	var got []transition
	emit := func(tr transition) { got = append(got, tr) }

	p.advance(at(59), testRules, emit)
	if len(got) != 0 {
		t.Fatal("anomaly confirmed after 59 s; hold is 60 s")
	}
	p.advance(at(60), testRules, emit)
	if len(got) != 1 || !got[0].started || got[0].baseline != 20 || got[0].visible != 8 ||
		got[0].startedAt != at(0) || got[0].origin != 64500 {
		t.Fatalf("want one STARTED transition (20 → 8 peers, started at t=0), got %+v", got)
	}

	// Back to 15/20 = 75%: above the loss threshold but below recovery (80%) → still open.
	for i := range 7 {
		p.announce(prefix, keys[i], 64500, nil, at(100), testRules)
	}
	p.advance(at(300), testRules, emit)
	if len(got) != 1 {
		t.Fatal("anomaly ended below the recovery threshold")
	}

	// 18/20 = 90% → recovering; ends after the hold time.
	for i := 7; i < 10; i++ {
		p.announce(prefix, keys[i], 64500, nil, at(400), testRules)
	}
	p.advance(at(459), testRules, emit)
	if len(got) != 1 {
		t.Fatal("anomaly ended before the hold time")
	}
	p.advance(at(460), testRules, emit)
	if len(got) != 2 || got[1].started || got[1].startedAt != at(0) || got[1].visible != 18 {
		t.Fatalf("want an ENDED transition for the same anomaly, got %+v", got)
	}
	if anomalyID("x", prefix, got[0].startedAt) != anomalyID("x", prefix, got[1].startedAt) {
		t.Error("start and end must share the anomaly ID")
	}
	if p.openAnomalies() != 0 || len(p.watch) != 0 {
		t.Error("state not back to normal")
	}
}

func TestShortDropIsNotAnAnomaly(t *testing.T) {
	p, keys, prefix := newTestState(20)
	for i := range 15 {
		p.withdraw(prefix, keys[i], at(0), testRules)
	}
	for i := range 15 {
		p.announce(prefix, keys[i], 64500, nil, at(30), testRules) // routers re-converged within 30 s
	}
	var got []transition
	p.advance(at(600), testRules, func(tr transition) { got = append(got, tr) })
	if len(got) != 0 || len(p.watch) != 0 {
		t.Fatalf("a 30-second dip must not raise an anomaly: %+v", got)
	}
}

func TestPeersGoingDownAreNotALoss(t *testing.T) {
	p, keys, prefix := newTestState(20)
	// A whole collector (about a third of the peers) disconnects.
	for _, k := range keys {
		if k.Collector == "rrc00" {
			p.peerDown(k)
		}
	}
	var got []transition
	p.advance(at(600), testRules, func(tr transition) { got = append(got, tr) })
	if tr, ok := p.evaluate(p.index[prefix], at(600), testThresholds); ok || len(got) != 0 || p.status[p.index[prefix]] != statusNormal {
		t.Fatalf("peer sessions going down raised an anomaly: %+v %+v", got, tr)
	}

	// After the session comes back the peer re-announces the prefix.
	p.peerUp(keys[0])
	p.announce(prefix, keys[0], 64500, nil, at(700), testRules)
	if !p.now(p.index[prefix]).has(0) {
		t.Error("re-announced route not recorded")
	}
}

func TestSmallPrefixesAreNotJudged(t *testing.T) {
	p, keys, _ := newTestState(20)
	small := netip.MustParsePrefix("198.51.100.0/24")
	for i := range 5 { // seen by only 5 peers, below MinBaselinePeers
		p.addSnapshotRoute(small, i, 64501)
	}
	for i := range 5 {
		p.withdraw(small, keys[i], at(0), testRules)
	}
	var got []transition
	p.advance(at(600), testRules, func(tr transition) { got = append(got, tr) })
	if len(got) != 0 {
		t.Fatalf("prefix with 5 observers raised an anomaly: %+v", got)
	}
}

func TestPartialPeersAreIgnored(t *testing.T) {
	keys := []peerKey{{"rrc00", netip.MustParseAddr("192.0.2.1")}, {"rrc00", netip.MustParseAddr("192.0.2.2")}}
	peers := newPeerTable(keys, []bool{true, false}, []bool{false, false})
	p := newPartitionState(0, peers, time.Unix(0, 0))
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	p.announce(prefix, keys[1], 64500, nil, at(0), testRules)                             // not full-table for IPv4
	p.announce(netip.MustParsePrefix("2001:db8::/32"), keys[0], 1, nil, at(0), testRules) // full for IPv4 only
	if len(p.prefixes) != 0 {
		t.Fatalf("routes from non-full-table peers were recorded: %v", p.prefixes)
	}
}

func BenchmarkAnnounce(b *testing.B) {
	p, keys, prefix := newTestState(616)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		p.announce(prefix, keys[i%len(keys)], 64500, nil, at(i), testRules)
		i++
	}
}
