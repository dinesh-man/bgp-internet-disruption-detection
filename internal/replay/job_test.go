package replay

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt/mrttest"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
)

var t0 = time.Date(2011, 1, 27, 22, 30, 0, 0, time.UTC)

// fakeArchive serves test update files by URL; anything else is missing.
type fakeArchive map[string][]byte

func (f fakeArchive) Fetch(_ context.Context, url, path string) (bool, error) {
	b, ok := f[url]
	if !ok {
		return false, ris.ErrNotFound
	}
	return true, os.WriteFile(path, mrttest.Gzip(b), 0o600)
}

type capture struct {
	mu   sync.Mutex
	recs []kafka.Record
}

func (c *capture) Produce(_ context.Context, rec kafka.Record, done func(error)) {
	c.mu.Lock()
	c.recs = append(c.recs, rec)
	c.mu.Unlock()
	done(nil)
}
func (c *capture) Flush(context.Context) error { return nil }

func TestJobMergesCollectorsInTimeOrderWithinWindow(t *testing.T) {
	p := netip.MustParseAddr
	ann := func(at time.Time, peer string, prefix string) mrttest.Update {
		return mrttest.Update{Time: at, Peer: p(peer), PeerASN: 64500, Path: []uint32{64500, 8452}, NextHop: p(peer),
			Announce: []netip.Prefix{netip.MustParsePrefix(prefix)}}
	}
	archive := fakeArchive{
		ris.UpdatesURL("https://archive", "rrc00", t0): mrttest.Updates([]mrttest.Update{
			ann(t0.Add(-time.Minute), "192.0.2.1", "41.32.0.0/12"), // before FROM: skipped
			ann(t0.Add(10*time.Second), "192.0.2.1", "41.33.0.0/16"),
			{Time: t0.Add(40 * time.Second), Peer: p("192.0.2.1"), PeerASN: 64500, Withdraw: []netip.Prefix{netip.MustParsePrefix("41.33.0.0/16")}},
		}),
		ris.UpdatesURL("https://archive", "rrc12", t0): mrttest.Updates([]mrttest.Update{
			ann(t0.Add(20*time.Second), "2001:db8::1", "2c0f:fc88::/32"),
			{Time: t0.Add(30 * time.Second), Peer: p("2001:db8::1"), PeerASN: 64501, State: [2]uint16{6, 1}}, // session down
			{Time: t0.Add(31 * time.Second), Peer: p("2001:db8::1"), PeerASN: 64501, State: [2]uint16{1, 2}}, // no RIS Live equivalent
		}),
		ris.UpdatesURL("https://archive", "rrc00", t0.Add(ris.Slot)): mrttest.Updates([]mrttest.Update{
			ann(t0.Add(6*time.Minute), "192.0.2.1", "41.34.0.0/16"), // after UNTIL: skipped
		}),
	}
	out := &capture{}
	j := &Job{
		Cfg: Config{Collectors: []string{"rrc00", "rrc12", "rrc99"}, From: t0, Until: t0.Add(6 * time.Minute), BaseURL: "https://archive",
			CacheDir: t.TempDir(), Workers: 2},
		Pub: out, DL: archive, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	j.Cfg.Until = t0.Add(5*time.Minute + 30*time.Second)
	if err := j.Run(context.Background()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	var got []string
	for _, r := range out.recs {
		var m struct {
			Data struct {
				Type        string   `json:"type"`
				Host        string   `json:"host"`
				State       string   `json:"state"`
				Withdrawals []string `json:"withdrawals"`
			} `json:"data"`
		}
		if err := json.Unmarshal(r.Value, &m); err != nil {
			t.Fatal(err)
		}
		got = append(got, r.Timestamp.Format("15:04:05")+" "+m.Data.Host+" "+m.Data.Type+m.Data.State+strings.Join(m.Data.Withdrawals, ","))
		if !strings.HasPrefix(string(r.Key), m.Data.Host+"|") || r.Headers[0].Value != "risarchive" {
			t.Errorf("record key %q / headers %v", r.Key, r.Headers)
		}
	}
	want := []string{
		"22:30:10 rrc00.ripe.net UPDATE",
		"22:30:20 rrc12.ripe.net UPDATE",
		"22:30:30 rrc12.ripe.net STATEdown",
		"22:30:40 rrc00.ripe.net UPDATE41.33.0.0/16",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("published:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestReplayNamesAreRequired(t *testing.T) {
	for _, name := range []string{"routing.raw", "bgp", "normalizer"} {
		if platform.RequireReplayName("X", name) == nil {
			t.Errorf("%q accepted as a replay name", name)
		}
	}
	for _, name := range []string{"replay.raw", "bgp_replay", "normalizer-replay"} {
		if err := platform.RequireReplayName("X", name); err != nil {
			t.Errorf("%q rejected: %v", name, err)
		}
	}
}

type fakeLag struct{ values []int64 }

func (f *fakeLag) Lag(context.Context, string, string) (int64, error) {
	v := f.values[0]
	if len(f.values) > 1 {
		f.values = f.values[1:]
	}
	return v, nil
}

func TestBackpressureWaitsForConsumer(t *testing.T) {
	lag := &fakeLag{values: []int64{5_000_000, 1_000}}
	j := &Job{Cfg: Config{LagGroup: "normalizer-replay", Topic: "replay.raw", MaxLag: 2_000_000}, Lag: lag,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	start := time.Now()
	if err := j.waitForConsumer(context.Background()); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < time.Second {
		t.Fatal("did not wait while the consumer was behind")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	lag.values = []int64{5_000_000}
	if err := j.waitForConsumer(ctx); err == nil {
		t.Fatal("waiting ignored cancellation")
	}
}
