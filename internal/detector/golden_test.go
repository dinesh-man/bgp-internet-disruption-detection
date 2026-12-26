package detector

import (
	"bytes"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

var update = flag.Bool("update", false, "rewrite the golden files of validation/fixtures")

const fixtures = "../../validation/fixtures"

// TestValidationFixtures runs small excerpts of real historical events
// (validation/fixtures, cut from the RIS archive with cmd/excerpt) through the
// detector with its default rules, and compares the anomalies with the reviewed
// golden files. Any change to detection shows up here: if it is intended, run
// `go test ./internal/detector ./internal/correlator -update` and review the
// golden files' diff. The anomalies file is the correlator test's input.
func TestValidationFixtures(t *testing.T) {
	dirs, _ := filepath.Glob(filepath.Join(fixtures, "*", "excerpt.json"))
	if len(dirs) == 0 {
		t.Fatal("no validation fixtures found")
	}
	for _, e := range dirs {
		dir := filepath.Dir(e)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			anomalies, sizes := runFixture(t, dir)
			var text strings.Builder
			var bin []byte
			for _, a := range anomalies {
				fmt.Fprintln(&text, describeAnomaly(a))
				b, err := proto.MarshalOptions{Deterministic: true}.Marshal(a)
				if err != nil {
					t.Fatal(err)
				}
				bin = binary.AppendUvarint(bin, uint64(len(b)))
				bin = append(bin, b...)
			}
			if len(anomalies) == 0 {
				t.Fatal("the excerpt produced no anomalies")
			}
			golden(t, filepath.Join(dir, "anomalies.txt"), []byte(text.String()))
			golden(t, filepath.Join(dir, "anomalies.binpb"), bin)
			golden(t, filepath.Join(dir, "sizes.txt"), []byte(sizes))
		})
	}
}

// runFixture builds the detector from the excerpt's snapshots and applies its
// update files in time order, as the replay does; it returns the anomalies and
// the published network sizes.
func runFixture(t *testing.T, dir string) ([]*routingv1.Anomaly, string) {
	t.Helper()
	snaps, _ := filepath.Glob(filepath.Join(dir, "*-bview.gz"))
	var files []SnapshotFile
	updates := map[string]string{}
	for _, s := range snaps {
		c := strings.TrimSuffix(filepath.Base(s), "-bview.gz")
		files = append(files, SnapshotFile{collector: c, path: s})
		updates[c] = filepath.Join(dir, c+"-updates.gz")
	}
	cfg := Config{InputTopic: "replay.normalized", FullTableRatio: DefaultFullTableRatio, BuildWorkers: 2,
		ShutdownTimeout: time.Second, Thresholds: DefaultThresholds}
	prod := &fakeProducer{}
	svc := NewService(cfg, 1, prod, &memStore{data: map[int32][]byte{}}, staticSnapshots{files},
		NewMetrics(prometheus.NewRegistry()), slog.New(slog.NewTextHandler(io.Discard, nil)))
	svc.SetControl(&fakeControl{resumed: map[int32]int64{}, offsets: map[int64]map[int32]int64{}})
	svc.SetNetworkSizes("sizes", 1)
	svc.Assigned([]int32{0})
	ctx := context.Background()
	if err := svc.load(ctx, []int32{0}); err != nil {
		t.Fatal(err)
	}
	st, r := svc.owned[0].state, svc.rules()
	var n int64
	if err := ris.MergeFiles(ctx, updates, func(c, _ string, _ int, u mrt.Update) error {
		for _, ev := range archiveEvents(c, u) {
			svc.applyEvent(ctx, st, ev, kafka.Message{Partition: 0, Offset: n}, r)
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var anomalies []*routingv1.Anomaly
	var sizes []string
	for _, rec := range prod.records {
		if rec.Topic == "sizes" {
			var s routingv1.NetworkSize
			if err := proto.Unmarshal(rec.Value, &s); err != nil {
				t.Fatal(err)
			}
			sizes = append(sizes, fmt.Sprintf("%d %d", s.GetAsn(), s.GetPrefixes()))
			continue
		}
		var a routingv1.Anomaly
		if err := proto.Unmarshal(rec.Value, &a); err != nil {
			t.Fatal(err)
		}
		anomalies = append(anomalies, &a)
	}
	slices.Sort(sizes)
	return anomalies, strings.Join(sizes, "\n") + "\n"
}

func describeAnomaly(a *routingv1.Anomaly) string {
	line := fmt.Sprintf("%s %s %s AS%d %s → %s",
		strings.TrimPrefix(a.GetPhase().String(), "ANOMALY_PHASE_"), strings.TrimPrefix(a.GetKind().String(), "ANOMALY_KIND_"),
		a.GetPrefix(), a.GetOriginAsn(), a.GetStartedAt().AsTime().Format(time.DateTime), a.GetObservedAt().AsTime().Format(time.TimeOnly))
	if v := a.GetVisibility(); v != nil {
		line += fmt.Sprintf(" visible %d/%d", v.GetVisiblePeers(), v.GetBaselinePeers())
	}
	if o := a.GetOrigin(); o != nil {
		line += fmt.Sprintf(" new AS%d by %d/%d", o.GetNewOrigin(), o.GetPeersWithNewOrigin(), o.GetPeersConsidered())
		if o.GetCoveringPrefix() != "" {
			line += " inside " + o.GetCoveringPrefix()
		}
	}
	if a.GetResolution() == routingv1.Resolution_RESOLUTION_NEW_NORMAL {
		line += " new-normal"
	}
	return line
}

// golden compares got with the golden file, or rewrites it with -update.
func golden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil { //nolint:gosec // fixture files are meant to be shared
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(got, want) {
		gotLines, wantLines := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
		for i := range max(len(gotLines), len(wantLines)) {
			g, w := line(gotLines, i), line(wantLines, i)
			if g != w {
				t.Fatalf("%s differs from the golden file at line %d:\n  got:  %s\n  want: %s\nIf the change is intended, run the tests with -update and review the diff.",
					filepath.Base(path), i+1, g, w)
			}
		}
		t.Fatalf("%s differs from the golden file; if intended, run with -update", filepath.Base(path))
	}
}

func line(lines []string, i int) string {
	if i < len(lines) {
		return lines[i]
	}
	return "(end of file)"
}
