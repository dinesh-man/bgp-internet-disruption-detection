//go:build integration && kafka

package normalizer

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"google.golang.org/protobuf/proto"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/prefixtable"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

// TestNormalizePipeline loads reference data into bgp_test, feeds the sample RIS
// messages plus one invalid message through temporary Kafka topics, and checks the
// normalized and dead-letter output.
func TestNormalizePipeline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	metrics := NewMetrics(prometheus.NewRegistry())

	// Reference data, written with the refdata login and read with the normalizer's.
	writer := connect(ctx, t, "POSTGRES_TEST_URL")
	if _, err := writer.Exec(ctx, `
		DELETE FROM refdata.address_blocks; DELETE FROM refdata.networks;
		INSERT INTO refdata.address_blocks (prefix, country, registry, status) VALUES
			('203.0.112.0/22', 'IN', 'apnic', 'allocated'), ('2001:db8::/32', 'AU', 'apnic', 'allocated');
		INSERT INTO refdata.networks (asn, name, org, country) VALUES (64500, 'EXAMPLE-NET', 'Example', 'IN');
		INSERT INTO refdata.load_runs (source, source_version, checksum, rows) VALUES ('test', '1', 'x', 3);`); err != nil {
		t.Fatalf("seed reference data: %v", err)
	}
	store := NewRefdataStore(connect(ctx, t, "POSTGRES_TEST_READER_URL"), time.Hour, metrics, log)
	if err := store.reloadIfNewer(ctx); err != nil || store.Current() == nil {
		t.Fatalf("load reference data: %v", err)
	}
	// After the database is recreated, load_runs ids start again from 1; a lower
	// version must still be picked up.
	loaded := store.Current().Version
	store.current.Store(&Refdata{Version: loaded + 1000, blocks: prefixtable.New[string]()})
	if err := store.reloadIfNewer(ctx); err != nil || store.Current().Version != loaded {
		t.Fatalf("reload after reset: version %d, err %v; want %d", store.Current().Version, err, loaded)
	}

	brokers := strings.Split(envOr("KAFKA_BROKERS", "kafka:9092"), ",")
	suffix := time.Now().UnixNano()
	raw, out, dlq := fmt.Sprintf("test.raw.%d", suffix), fmt.Sprintf("test.normalized.%d", suffix), fmt.Sprintf("test.dlq.%d", suffix)
	admin, err := kgo.NewClient(kgo.SeedBrokers(brokers...))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	for topic, partitions := range map[string]int32{raw: 1, out: 3, dlq: 1} {
		createTopic(ctx, t, admin, topic, partitions)
	}

	// Feed the samples and one invalid message.
	feed, err := kafka.NewProducer(kafka.ProducerConfig{Brokers: brokers, Topic: raw, ClientID: "test-feed", MaxBufferedRecords: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range append(samples(t), []byte("not json")) {
		feed.Produce(ctx, kafka.Record{Key: []byte("k"), Value: v, Headers: []kafka.Header{{Key: "source", Value: "rislive"}}}, func(err error) {
			if err != nil {
				t.Errorf("feed: %v", err)
			}
		})
	}
	if err := feed.Close(10 * time.Second); err != nil {
		t.Fatal(err)
	}

	// Run the normalizer against the temporary topics.
	producer, err := kafka.NewProducer(kafka.ProducerConfig{Brokers: brokers, Topic: out, ClientID: "test-normalizer", MaxBufferedRecords: 1000})
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close(5 * time.Second) //nolint:errcheck
	partitions, err := producer.Partitions(ctx, out)
	if err != nil || partitions != 3 {
		t.Fatalf("Partitions() = %d, %v", partitions, err)
	}
	consumer, err := kafka.NewConsumer(kafka.ConsumerConfig{Brokers: brokers, Group: "test-normalizer-" + fmt.Sprint(suffix), Topics: []string{raw}})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- consumer.Run(runCtx, NewService(producer, store, dlq, partitions, metrics, log)) }()

	// 5 route events + 1 peer state on each of 3 partitions; 1 dead letter.
	normalized := readAll(ctx, t, brokers, out, 8)
	dead := readAll(ctx, t, brokers, dlq, 1)
	stop()
	if err := <-done; err != nil {
		t.Fatalf("consumer.Run() = %v", err)
	}

	peerStates := map[int32]bool{}
	for _, r := range normalized {
		var e routingv1.RoutingEvent
		if err := proto.Unmarshal(r.Value, &e); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if e.GetPeerState() != nil {
			peerStates[r.Partition] = true
			continue
		}
		if string(r.Key) != e.GetRoute().GetPrefix() {
			t.Errorf("record key %q does not match prefix %q", r.Key, e.GetRoute().GetPrefix())
		}
		if e.GetRoute().GetPrefix() == "203.0.113.0/24" && e.GetRoute().GetAction() == routingv1.Action_ACTION_ANNOUNCE &&
			(e.GetRoute().GetPrefixCountry() != "IN" || e.GetRoute().GetOriginName() != "EXAMPLE-NET") {
			t.Errorf("enrichment missing: %v", e.GetRoute())
		}
	}
	if len(peerStates) != 3 {
		t.Errorf("peer state reached partitions %v, want all 3", peerStates)
	}
	if string(dead[0].Value) != "not json" {
		t.Errorf("dead letter = %q", dead[0].Value)
	}
}

func readAll(ctx context.Context, t *testing.T, brokers []string, topic string, want int) []*kgo.Record {
	t.Helper()
	cl, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	var recs []*kgo.Record
	for len(recs) < want {
		fetches := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			t.Fatalf("read %d of %d records from %s", len(recs), want, topic)
		}
		recs = append(recs, fetches.Records()...)
	}
	return recs
}

func createTopic(ctx context.Context, t *testing.T, cl *kgo.Client, name string, partitions int32) {
	t.Helper()
	req := kmsg.NewPtrCreateTopicsRequest()
	topic := kmsg.NewCreateTopicsRequestTopic()
	topic.Topic, topic.NumPartitions, topic.ReplicationFactor = name, partitions, 1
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

func connect(ctx context.Context, t *testing.T, env string) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv(env)
	if url == "" {
		t.Skipf("%s not set; run inside the dev container with the compose stack up", env)
	}
	pool, err := postgres.Connect(ctx, url, "normalizer-test", 2)
	if err != nil {
		t.Fatalf("connect %s: %v", env, err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
