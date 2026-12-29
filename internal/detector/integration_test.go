//go:build integration && kafka

package detector

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"google.golang.org/protobuf/proto"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

// TestDetectorEndToEnd runs the detector against temporary Kafka topics and the
// bgp_test database: it builds state from a snapshot, finds where the snapshot time
// is in Kafka, detects a visibility loss, and saves a checkpoint when it stops.
func TestDetectorEndToEnd(t *testing.T) {
	url := os.Getenv("POSTGRES_TEST_DETECTOR_URL")
	if url == "" {
		t.Skip("POSTGRES_TEST_DETECTOR_URL not set; run inside the dev container with the compose stack up")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool, err := postgres.Connect(ctx, url, "detector-test", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	brokers := strings.Split(envOr("KAFKA_BROKERS", "kafka:9092"), ",")
	suffix := time.Now().UnixNano()
	in, out := fmt.Sprintf("test.normalized.%d", suffix), fmt.Sprintf("test.anomalies.%d", suffix)
	admin, err := kgo.NewClient(kgo.SeedBrokers(brokers...))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	createTopic(ctx, t, admin, in)
	createTopic(ctx, t, admin, out)

	// Events: the record timestamps place the snapshot time between the first
	// (old, ignored) event and the withdrawals.
	prefixes := testPrefixes(10)
	prefix := prefixes[3]
	start := time.Now().Add(-time.Hour).Truncate(time.Second)
	var recs []*kgo.Record
	old := &kgo.Record{Topic: in, Key: []byte(prefix.String()), Timestamp: snapTime.Add(-time.Minute),
		Value: routeEvent(t, routingv1.Action_ACTION_WITHDRAW, "rrc00", 11, prefix, snapTime.Add(-time.Minute))}
	recs = append(recs, old)
	for i := range 18 {
		c := []string{"rrc00", "rrc01"}[i%2]
		recs = append(recs, &kgo.Record{Topic: in, Key: []byte(prefix.String()), Timestamp: start,
			Value: routeEvent(t, routingv1.Action_ACTION_WITHDRAW, c, i/2, prefix, start)})
	}
	recs = append(recs, &kgo.Record{Topic: in, Key: []byte(prefixes[5].String()), Timestamp: start.Add(2 * time.Minute),
		Value: routeEvent(t, routingv1.Action_ACTION_ANNOUNCE, "rrc00", 0, prefixes[5], start.Add(2*time.Minute))})
	if err := admin.ProduceSync(ctx, recs...).FirstErr(); err != nil {
		t.Fatal(err)
	}

	// Run the detector.
	cfg := Config{InputTopic: in, OutputTopic: out, FullTableRatio: 0.9, BuildWorkers: 2, ShutdownTimeout: 10 * time.Second,
		CheckpointInterval: time.Hour, SnapshotCheck: time.Hour,
		Thresholds: Thresholds{MinBaselinePeers: 10, LossRatio: 0.5, RecoveryRatio: 0.8, Hold: time.Minute}}
	producer, err := kafka.NewProducer(kafka.ProducerConfig{Brokers: brokers, Topic: out, ClientID: "test-detector", MaxBufferedRecords: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close(5 * time.Second) //nolint:errcheck
	store := NewCheckpointStore(pool, in)
	svc := NewService(cfg, 1, producer, store, staticSnapshots{writeSnapshots(t, prefixes)},
		NewMetrics(prometheus.NewRegistry()), slog.New(slog.NewTextHandler(io.Discard, nil)))
	consumer, err := kafka.NewConsumer(kafka.ConsumerConfig{Brokers: brokers, Group: fmt.Sprintf("test-detector-%d", suffix),
		Topics: []string{in}, Assignment: svc})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetControl(consumer)
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 2)
	go func() { done <- svc.Run(runCtx) }()
	go func() { done <- consumer.Run(runCtx, svc) }()

	got := readOne(ctx, t, brokers, out)
	stop()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatalf("run: %v", err)
		}
	}

	var a routingv1.Anomaly
	if err := proto.Unmarshal(got.Value, &a); err != nil {
		t.Fatal(err)
	}
	if a.GetPhase() != routingv1.AnomalyPhase_ANOMALY_PHASE_STARTED || a.GetPrefix() != prefix.String() ||
		a.GetVisibility().GetBaselinePeers() != 24 || a.GetVisibility().GetVisiblePeers() != 6 {
		t.Fatalf("unexpected anomaly: %v", &a)
	}

	// Leaving the group saved a checkpoint positioned after the last event.
	c, ok, err := store.Load(ctx, 0)
	if err != nil || !ok {
		t.Fatalf("checkpoint not saved: %v", err)
	}
	if c.state.offset != int64(len(recs)) || c.partitions != 1 || c.state.status[c.state.index[prefix]] != statusLost {
		t.Fatalf("checkpoint offset %d (want %d), partitions %d", c.state.offset, len(recs), c.partitions)
	}

	// Least privilege: the detector login can only work with its checkpoints.
	for _, stmt := range []string{
		`CREATE TABLE detector.not_allowed (id int)`,
		`DELETE FROM detector.checkpoints`,
		`SELECT count(*) FROM refdata.networks`,
	} {
		if _, err := pool.Exec(ctx, stmt); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%q: got %v, want permission denied", stmt, err)
		}
	}
}

func readOne(ctx context.Context, t *testing.T, brokers []string, topic string) *kgo.Record {
	t.Helper()
	cl, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	for {
		fetches := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			t.Fatalf("no record on %s", topic)
		}
		if recs := fetches.Records(); len(recs) > 0 {
			return recs[0]
		}
	}
}

func createTopic(ctx context.Context, t *testing.T, cl *kgo.Client, name string) {
	t.Helper()
	req := kmsg.NewPtrCreateTopicsRequest()
	topic := kmsg.NewCreateTopicsRequestTopic()
	topic.Topic, topic.NumPartitions, topic.ReplicationFactor = name, 1, 1
	req.Topics = append(req.Topics, topic)
	resp, err := req.RequestWith(ctx, cl)
	if err != nil {
		t.Fatalf("create topic %s: %v", name, err)
	}
	if code := resp.Topics[0].ErrorCode; code != 0 {
		t.Fatalf("create topic %s: error code %d", name, code)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		del := kmsg.NewPtrDeleteTopicsRequest()
		dt := kmsg.NewDeleteTopicsRequestTopic()
		dt.Topic = &name
		del.Topics = append(del.Topics, dt)
		del.TopicNames = []string{name}
		_, _ = del.RequestWith(ctx, cl)
	})
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
