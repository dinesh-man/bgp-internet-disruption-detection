// Package kafka wraps the franz-go client with the producer and consumer settings
// shared by all components. Components keep their own processing logic.
package kafka

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// ErrBufferFull is reported to a delivery callback when the producer's in-memory
// buffer is full and the record was rejected without blocking.
var ErrBufferFull = kgo.ErrMaxBuffered

// Header is a Kafka record header.
type Header struct {
	Key   string
	Value string
}

// Record is a message to publish.
type Record struct {
	// Topic overrides the producer's default topic when set.
	Topic   string
	Key     []byte
	Value   []byte
	Headers []Header
	// Partition is used instead of the key-based choice when ExplicitPartition is
	// true, for example to send the same event to every partition.
	Partition         int32
	ExplicitPartition bool
	// Timestamp is the record's time (Kafka CreateTime); zero means now. Setting it
	// to the event time keeps time-based offset lookups correct for replays.
	Timestamp time.Time
}

// ProducerConfig configures a Producer.
type ProducerConfig struct {
	Brokers  []string
	Topic    string // default topic
	ClientID string
	// MaxBufferedRecords bounds memory use. When reached, Publish rejects records
	// with ErrBufferFull and Produce waits for space.
	MaxBufferedRecords int
	// Linger is how long to wait for more records before sending a batch.
	Linger time.Duration
}

// Producer publishes records asynchronously. It is idempotent (broker-side
// de-duplication of retries), waits for all in-sync replicas and compresses batches
// with zstd. Records with the same key always go to the same partition.
type Producer struct {
	client *kgo.Client
}

// NewProducer creates a producer. It does not contact the brokers; use Ping to
// check connectivity.
func NewProducer(cfg ProducerConfig) (*Producer, error) {
	if len(cfg.Brokers) == 0 || cfg.Topic == "" {
		return nil, errors.New("kafka producer: brokers and topic are required")
	}
	client, err := kgo.NewClient(
		kgo.SeedBrokers(cfg.Brokers...),
		kgo.ClientID(cfg.ClientID),
		kgo.DefaultProduceTopic(cfg.Topic),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.ProducerBatchCompression(kgo.ZstdCompression()),
		kgo.ProducerLinger(cfg.Linger),
		kgo.MaxBufferedRecords(cfg.MaxBufferedRecords),
		kgo.RecordPartitioner(explicitOrKeyPartitioner{byKey: kgo.StickyKeyPartitioner(nil)}),
	)
	if err != nil {
		return nil, fmt.Errorf("kafka producer: %w", err)
	}
	return &Producer{client: client}, nil
}

// Publish enqueues rec without ever blocking. done is called exactly once, from a
// producer goroutine, with nil after the brokers acknowledge the record, with
// ErrBufferFull if the buffer was full, or with the delivery error. Use it where
// the caller must never wait, such as the live-feed reader.
func (p *Producer) Publish(rec Record, done func(error)) {
	// Records are not tied to a request context: buffered records must still be
	// delivered while the process drains during shutdown.
	p.client.TryProduce(context.Background(), p.record(rec), func(_ *kgo.Record, err error) { done(err) })
}

// Produce enqueues rec, waiting for buffer space if necessary, which slows the
// caller down to the rate Kafka accepts. done is called exactly once with the
// delivery result. Use it in stream processors, where waiting is the right
// backpressure. It returns early with ctx's error if ctx is cancelled while waiting.
func (p *Producer) Produce(ctx context.Context, rec Record, done func(error)) {
	p.client.Produce(ctx, p.record(rec), func(_ *kgo.Record, err error) { done(err) })
}

func (p *Producer) record(rec Record) *kgo.Record {
	r := &kgo.Record{Topic: rec.Topic, Key: rec.Key, Value: rec.Value, Timestamp: rec.Timestamp}
	if len(rec.Headers) > 0 {
		r.Headers = make([]kgo.RecordHeader, len(rec.Headers))
		for i, h := range rec.Headers {
			r.Headers[i] = kgo.RecordHeader{Key: h.Key, Value: []byte(h.Value)}
		}
	}
	if rec.ExplicitPartition {
		r.Context = context.WithValue(context.Background(), explicitPartitionKey{}, rec.Partition)
	}
	return r
}

// Flush waits until every buffered record has been acknowledged or failed.
func (p *Producer) Flush(ctx context.Context) error {
	return p.client.Flush(ctx)
}

// Ping checks that at least one broker is reachable.
func (p *Producer) Ping(ctx context.Context) error {
	return p.client.Ping(ctx)
}

// Partitions returns the number of partitions of topic.
func (p *Producer) Partitions(ctx context.Context, topic string) (int, error) {
	return partitions(ctx, p.client, topic)
}

// TopicPartitions returns the number of partitions of topic, using a short-lived
// client.
func TopicPartitions(ctx context.Context, brokers []string, topic string) (int, error) {
	client, err := kgo.NewClient(kgo.SeedBrokers(brokers...))
	if err != nil {
		return 0, fmt.Errorf("kafka: %w", err)
	}
	defer client.Close()
	return partitions(ctx, client, topic)
}

func partitions(ctx context.Context, client *kgo.Client, topic string) (int, error) {
	req := kmsg.NewPtrMetadataRequest()
	t := kmsg.NewMetadataRequestTopic()
	t.Topic = kmsg.StringPtr(topic)
	req.Topics = append(req.Topics, t)
	resp, err := req.RequestWith(ctx, client)
	if err != nil {
		return 0, fmt.Errorf("kafka metadata: %w", err)
	}
	if len(resp.Topics) != 1 || resp.Topics[0].ErrorCode != 0 || len(resp.Topics[0].Partitions) == 0 {
		return 0, fmt.Errorf("kafka metadata: topic %q not found", topic)
	}
	return len(resp.Topics[0].Partitions), nil
}

// Close flushes buffered records, waiting at most timeout, then closes the client.
func (p *Producer) Close(timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := p.client.Flush(ctx)
	p.client.Close()
	if err != nil {
		return fmt.Errorf("kafka producer flush: %w", err)
	}
	return nil
}

// explicitPartitionKey marks, in a record's context, the partition it must go to.
type explicitPartitionKey struct{}

// explicitOrKeyPartitioner sends records carrying an explicit partition there and
// all other records to the partition chosen by hashing their key.
type explicitOrKeyPartitioner struct {
	byKey kgo.Partitioner
}

func (p explicitOrKeyPartitioner) ForTopic(topic string) kgo.TopicPartitioner {
	return explicitOrKeyTopicPartitioner{byKey: p.byKey.ForTopic(topic)}
}

type explicitOrKeyTopicPartitioner struct {
	byKey kgo.TopicPartitioner
}

func (t explicitOrKeyTopicPartitioner) RequiresConsistency(r *kgo.Record) bool {
	return explicitPartition(r) >= 0 || t.byKey.RequiresConsistency(r)
}

func (t explicitOrKeyTopicPartitioner) Partition(r *kgo.Record, n int) int {
	if p := explicitPartition(r); p >= 0 && p < n {
		return p
	}
	return t.byKey.Partition(r, n)
}

func explicitPartition(r *kgo.Record) int {
	if r.Context == nil {
		return -1
	}
	if p, ok := r.Context.Value(explicitPartitionKey{}).(int32); ok {
		return int(p)
	}
	return -1
}
