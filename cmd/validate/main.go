// Command validate checks a finished historical replay: it waits until the replay
// pipeline has processed everything, compares the incidents with the event's
// expectations, and compares evidence hashes with an earlier run of the same
// event. It exits non-zero if any check fails.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/validate"
)

type results struct {
	Event        string              `json:"event"`
	CheckedAt    time.Time           `json:"checked_at"`
	Results      []validate.Result   `json:"results"`
	Reproducible *string             `json:"reproducible,omitempty"`
	Incidents    []validate.Incident `json:"incidents"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "validate:", err)
		os.Exit(1)
	}
}

func run() error {
	eventPath := flag.String("event", "", "event file (validation/events/<name>.json)")
	resultsPath := flag.String("results", "", "results file; if it exists, evidence hashes are compared with it")
	waitReady := flag.Bool("wait-ready", false, "only wait until the replay detector and correlator are ready for data")
	flag.Parse()
	if *waitReady {
		return waitForReady(os.Getenv("DETECTOR_URL"), os.Getenv("CORRELATOR_URL"))
	}
	if *eventPath == "" || *resultsPath == "" {
		return errors.New("usage: validate -event <file> -results <file>")
	}
	pgURL, brokers := os.Getenv("POSTGRES_REPLAY_URL"), strings.Split(os.Getenv("KAFKA_BROKERS"), ",")
	if pgURL == "" || brokers[0] == "" {
		return errors.New("POSTGRES_REPLAY_URL and KAFKA_BROKERS must be set")
	}
	event, err := validate.LoadEvent(*eventPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()

	if err := waitForDrain(ctx, brokers, os.Getenv("DETECTOR_METRICS_URL")); err != nil {
		return err
	}
	pool, err := postgres.Connect(ctx, pgURL, "validate", 2)
	if err != nil {
		return err
	}
	defer pool.Close()
	incidents, err := validate.LoadIncidents(ctx, pool)
	if err != nil {
		return err
	}

	out := results{Event: event.Name, CheckedAt: time.Now().UTC(), Results: validate.Check(event, incidents), Incidents: incidents}
	fmt.Printf("\n%s — %s\n%d incidents in the replay\n\n", event.Name, event.Description, len(incidents))
	failed := 0
	for _, r := range out.Results {
		mark := "PASS"
		if !r.Passed {
			mark, failed = "FAIL", failed+1
		}
		fmt.Printf("  %s  %s\n        %s\n", mark, r.Title, r.Detail)
		if r.Incident != nil {
			fmt.Printf("        report: %s\n", r.Incident.Summary)
		}
	}
	if prev, err := os.ReadFile(*resultsPath); err == nil {
		var earlier results
		if err := json.Unmarshal(prev, &earlier); err != nil {
			return fmt.Errorf("%s: %w", *resultsPath, err)
		}
		same, msg := validate.Reproducible(earlier.Incidents, incidents)
		fmt.Printf("\n  %s  Reproducible: same evidence as the run of %s\n        %s\n", map[bool]string{true: "PASS", false: "FAIL"}[same],
			earlier.CheckedAt.Format(time.RFC3339), strings.ReplaceAll(msg, "\n", "\n        "))
		if !same {
			return errors.New("replay is not reproducible")
		}
		out.Reproducible = &msg
	} else {
		fmt.Printf("\n  (first run: results saved to %s; run the replay again to check reproducibility)\n", *resultsPath)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*resultsPath, append(b, '\n'), 0o644); err != nil { //nolint:gosec // results are meant to be shared
		return err
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d expectations failed", failed, len(out.Results))
	}
	return nil
}

// waitForDrain waits until the replay normalizer and correlator have committed
// everything, the detector has stopped processing events, and one more country
// rollup (every minute) has run.
func waitForDrain(ctx context.Context, brokers []string, detectorMetrics string) error {
	lag, err := kafka.NewLagReader(brokers)
	if err != nil {
		return err
	}
	defer lag.Close()
	var lastEvents float64 = -1
	stable := 0
	for {
		n, err1 := lag.Lag(ctx, "normalizer-replay", "replay.raw")
		c, err2 := lag.Lag(ctx, "correlator-replay", "replay.anomalies")
		events, err3 := metricSum(ctx, detectorMetrics, "detector_events_total")
		if err := errors.Join(err1, err2, err3); err != nil {
			return fmt.Errorf("waiting for the replay pipeline: %w", err)
		}
		if n == 0 && c == 0 && events == lastEvents {
			stable++
		} else {
			stable = 0
		}
		if stable >= 6 { // 30 s without progress
			break
		}
		fmt.Printf("\rwaiting for the replay pipeline: normalizer lag %d, correlator lag %d, detector events %.0f   ", n, c, events)
		lastEvents = events
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	fmt.Println("\nreplay pipeline drained; waiting for the last country rollup")
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(70 * time.Second):
	}
	return nil
}

// metricSum adds up every series of a Prometheus counter.
func metricSum(ctx context.Context, url, name string) (float64, error) {
	if url == "" {
		return 0, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) //nolint:gosec // URL from the operator's own setting, not untrusted input
	if err != nil {
		return 0, err
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // as above
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var sum float64
	s := bufio.NewScanner(io.LimitReader(resp.Body, 16<<20))
	for s.Scan() {
		line := s.Text()
		if !strings.HasPrefix(line, name) || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.LastIndexByte(line, ' '); i > 0 {
			if v, err := strconv.ParseFloat(line[i+1:], 64); err == nil {
				sum += v
			}
		}
	}
	return sum, s.Err()
}

// waitForReady waits until the replay detector has built its state from the
// historical snapshot (and so published network sizes) and the replay correlator
// has loaded those sizes. Publishing history only then means start-up timing
// cannot change the results.
func waitForReady(detector, correlator string) error {
	if detector == "" || correlator == "" {
		return errors.New("DETECTOR_URL and CORRELATOR_URL must be set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	var lastSized float64 = -1
	stable := 0
	for {
		ready := false
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, detector+"/readyz", nil); err == nil { //nolint:gosec // operator setting
			if resp, err := http.DefaultClient.Do(req); err == nil { //nolint:gosec // as above
				ready = resp.StatusCode == http.StatusOK
				_ = resp.Body.Close()
			}
		}
		sized, err := metricSum(ctx, correlator+"/metrics", "correlator_sized_networks")
		if ready && err == nil && sized > 0 && sized == lastSized {
			stable++
		} else {
			stable = 0
		}
		if stable >= 3 {
			fmt.Printf("\nreplay pipeline ready: %.0f networks with known sizes\n", sized)
			return nil
		}
		fmt.Printf("\rwaiting for the replay detector to build its state from the historical snapshot (correlator knows %.0f network sizes)   ", sized)
		lastSized = sized
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}
