package detector

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt/mrttest"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
)

// gapControl is a partition control whose oldest Kafka record moves on between
// rounds, as retention deletes records while the gap is being filled.
type gapControl struct {
	fakeControl
	rounds []gapRound
	round  int // advances each time the oldest record's time is read
}

type gapRound struct {
	earliest int64
	oldest   time.Time
}

func (g *gapControl) current() gapRound { return g.rounds[min(g.round, len(g.rounds)-1)] }

func (g *gapControl) ListOffsets(_ context.Context, _ string, parts []int32, millis int64) (map[int32]int64, error) {
	out := map[int32]int64{}
	for _, p := range parts {
		switch millis {
		case kafka.OffsetEarliest:
			out[p] = g.current().earliest
		case kafka.OffsetLatest:
			out[p] = 10_000
		default: // the snapshot time: older than every retained record
			out[p] = g.rounds[0].earliest
		}
	}
	return out, nil
}

func (g *gapControl) RecordTimes(_ context.Context, _ string, offsets map[int32]int64) (map[int32]time.Time, error) {
	out := map[int32]time.Time{}
	for p := range offsets {
		out[p] = g.current().oldest
	}
	g.round++
	return out, nil
}

type fakeArchive map[string][]byte

func (f fakeArchive) Fetch(_ context.Context, url, path string) (bool, error) {
	b, ok := f[url]
	if !ok {
		return false, ris.ErrNotFound
	}
	return true, os.WriteFile(path, mrttest.Gzip(b), 0o600)
}

func TestGapBeforeKafkaIsFilledFromTheArchive(t *testing.T) {
	prefixes := testPrefixes(30)
	files := writeSnapshots(t, prefixes)
	withdraw := func(at time.Time, prefix netip.Prefix) []mrttest.Update {
		var ups []mrttest.Update
		for i := range 9 { // 9 of each collector's 12 full-table peers
			ups = append(ups, mrttest.Update{Time: at, Peer: netip.AddrFrom4([4]byte{192, 0, 0, byte(i + 1)}), PeerASN: uint32(64496 + i), //nolint:gosec // test data
				Withdraw: []netip.Prefix{prefix}})
		}
		return ups
	}
	slot := func(t time.Time) string { return ris.UpdatesURL("https://archive", "rrc00", t) }
	archive := fakeArchive{
		// Before Kafka's oldest record (first round: +20 min): must be applied.
		slot(snapTime.Add(10 * time.Minute)): mrttest.Updates(withdraw(snapTime.Add(10*time.Minute), prefixes[3])),
		// Deleted from Kafka while the gap was filled (second round: +30 min): applied too.
		slot(snapTime.Add(25 * time.Minute)): mrttest.Updates(withdraw(snapTime.Add(25*time.Minute), prefixes[4])),
		// Still in Kafka: must not be applied from the archive as well.
		slot(snapTime.Add(30 * time.Minute)): mrttest.Updates(withdraw(snapTime.Add(31*time.Minute), prefixes[5])),
	}
	for m := time.Duration(0); m < 40*time.Minute; m += ris.Slot {
		if _, ok := archive[slot(snapTime.Add(m))]; !ok {
			archive[slot(snapTime.Add(m))] = mrttest.Updates(nil) // published, but empty for these prefixes
		}
	}
	control := &gapControl{fakeControl: fakeControl{resumed: map[int32]int64{}}, rounds: []gapRound{
		{earliest: 500, oldest: snapTime.Add(20 * time.Minute)},
		{earliest: 700, oldest: snapTime.Add(30 * time.Minute)},
	}}
	cfg := Config{InputTopic: "routing.normalized", FullTableRatio: 0.9, BuildWorkers: 1, ShutdownTimeout: time.Second, Thresholds: testThresholds}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	metrics := NewMetrics(prometheus.NewRegistry())
	svc := NewService(cfg, 1, &fakeProducer{}, &memStore{data: map[int32][]byte{}}, staticSnapshots{files}, metrics, log)
	svc.SetControl(control)
	svc.SetArchive(&ris.UpdateFiles{BaseURL: "https://archive", Collectors: []string{"rrc00"}, Dir: t.TempDir(), Workers: 1, DL: archive, Log: log})
	svc.Assigned([]int32{0})
	if err := svc.load(context.Background(), []int32{0}); err != nil {
		t.Fatal(err)
	}

	st := svc.owned[0].state
	visible := func(p netip.Prefix) int { return st.now(st.index[p]).andCount(st.up) }
	if st.warming || st.offset != 700 || control.resumed[0] != 700 {
		t.Fatalf("want exact state resumed at Kafka's oldest offset 700, got warming=%v offset=%d resumed=%d", st.warming, st.offset, control.resumed[0])
	}
	if visible(prefixes[3]) != 15 || visible(prefixes[4]) != 15 {
		t.Fatalf("archive withdrawals before Kafka's oldest record not applied: %d and %d visible, want 15", visible(prefixes[3]), visible(prefixes[4]))
	}
	if got := testutil.ToFloat64(metrics.GapFillRecords); got != 18 {
		t.Errorf("gap fill metric = %v, want 18 (two withdrawals by 9 peers)", got)
	}
	if visible(prefixes[5]) != 24 {
		t.Fatalf("a withdrawal Kafka still holds was applied from the archive too: %d visible, want 24", visible(prefixes[5]))
	}
}

func TestWithoutArchiveTheStateWarmsUp(t *testing.T) {
	files := writeSnapshots(t, testPrefixes(10))
	control := &gapControl{fakeControl: fakeControl{resumed: map[int32]int64{}}, rounds: []gapRound{{earliest: 500, oldest: snapTime.Add(time.Hour)}}}
	cfg := Config{InputTopic: "routing.normalized", FullTableRatio: 0.9, BuildWorkers: 1, ShutdownTimeout: time.Second, Thresholds: testThresholds}
	svc := NewService(cfg, 1, &fakeProducer{}, &memStore{data: map[int32][]byte{}}, staticSnapshots{files},
		NewMetrics(prometheus.NewRegistry()), slog.New(slog.NewTextHandler(io.Discard, nil)))
	svc.SetControl(control)
	svc.Assigned([]int32{0})
	if err := svc.load(context.Background(), []int32{0}); err != nil {
		t.Fatal(err)
	}
	if st := svc.owned[0].state; !st.warming || st.offset != 500 {
		t.Fatalf("without gap filling the partition must be marked warming up: warming=%v offset=%d", st.warming, st.offset)
	}
}
