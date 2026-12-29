//go:build integration && kafka

package ingestor

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
)

// TestPublishToKafka sends a RIS Live message through the service and the real
// producer, then reads it back from a temporary topic on the compose Kafka broker.
func TestPublishToKafka(t *testing.T) {
	brokers := strings.Split(envOr("KAFKA_BROKERS", "kafka:9092"), ",")
	topic := fmt.Sprintf("test.ingestor.%d", time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	admin, err := kgo.NewClient(kgo.SeedBrokers(brokers...))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	createTopic(ctx, t, admin, topic)
	t.Cleanup(func() { deleteTopic(admin, topic) })

	producer, err := kafka.NewProducer(kafka.ProducerConfig{
		Brokers: brokers, Topic: topic, ClientID: "ingestor-test", MaxBufferedRecords: 100, Linger: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile("testdata/ris_message.json")
	if err != nil {
		t.Fatal(err)
	}
	svc, m := newTestService(producer)
	svc.Handle(Message{Data: sample, ReceivedAt: time.Now().UTC()})
	if err := producer.Close(10 * time.Second); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if got := testutil.ToFloat64(m.Published); got != 1 {
		t.Fatalf("published = %v, want 1 acknowledged record", got)
	}

	consumer, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer consumer.Close()
	fetches := consumer.PollRecords(ctx, 1)
	if errs := fetches.Errors(); len(errs) > 0 {
		t.Fatalf("poll: %v", errs)
	}
	recs := fetches.Records()
	if len(recs) != 1 {
		t.Fatalf("consumed %d records, want 1", len(recs))
	}
	rec := recs[0]
	if string(rec.Key) != "rrc13.ripe.net|195.208.208.147" || string(rec.Value) != string(sample) {
		t.Errorf("unexpected record key=%q", rec.Key)
	}
	headers := map[string]string{}
	for _, h := range rec.Headers {
		headers[h.Key] = string(h.Value)
	}
	if headers["source"] != "rislive" || headers["schema"] != "rislive.message.v1" || headers["received_at"] == "" {
		t.Errorf("unexpected headers: %v", headers)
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
		t.Fatalf("create topic: %v", err)
	}
	if code := resp.Topics[0].ErrorCode; code != 0 {
		t.Fatalf("create topic: error code %d", code)
	}
}

func deleteTopic(cl *kgo.Client, name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req := kmsg.NewPtrDeleteTopicsRequest()
	req.TopicNames = []string{name}
	topic := kmsg.NewDeleteTopicsRequestTopic()
	topic.Topic = &name
	req.Topics = append(req.Topics, topic)
	_, _ = req.RequestWith(ctx, cl)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
