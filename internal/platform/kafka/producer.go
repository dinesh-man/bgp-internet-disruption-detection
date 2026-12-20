// Package kafka wraps the franz-go client with the producer settings shared by all
// components. Components keep their own processing and delivery-handling logic.
package kafka

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

// ErrBufferFull is reported to a delivery callback when the producer's in-memory
// buffer is full and the record was rejected without blocking.
var ErrBufferFull = kgo.ErrMaxBuffered

// Header is a Kafka record header.
type Header struct {
	Key   string
	Value string
}

// Record is a message to publish. The topic is fixed per producer.
type Record struct {
	Key     []byte
	Value   []byte
	Headers []Header
}

// ProducerConfig configures a Producer.
type ProducerConfig struct {
	Brokers  []string
	Topic    string
	ClientID string
	// MaxBufferedRecords bounds memory use; when reached, Publish rejects records
	// with ErrBufferFull instead of blocking the caller.
	MaxBufferedRecords int
	// Linger is how long to wait for more records before sending a batch.
	Linger time.Duration
}

// Producer publishes records asynchronously. It is idempotent (broker-side
// de-duplication of retries), waits for all in-sync replicas and compresses batches
// with zstd.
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
	)
	if err != nil {
		return nil, fmt.Errorf("kafka producer: %w", err)
	}
	return &Producer{client: client}, nil
}

// Publish enqueues rec without blocking. done is called exactly once, from a
// producer goroutine, with nil after the brokers acknowledge the record, with
// ErrBufferFull if the buffer was full, or with the delivery error.
func (p *Producer) Publish(rec Record, done func(error)) {
	r := &kgo.Record{Key: rec.Key, Value: rec.Value}
	if len(rec.Headers) > 0 {
		r.Headers = make([]kgo.RecordHeader, len(rec.Headers))
		for i, h := range rec.Headers {
			r.Headers[i] = kgo.RecordHeader{Key: h.Key, Value: []byte(h.Value)}
		}
	}
	// Records are not tied to a request context: buffered records must still be
	// delivered while the process drains during shutdown.
	p.client.TryProduce(context.Background(), r, func(_ *kgo.Record, err error) { done(err) })
}

// Ping checks that at least one broker is reachable.
func (p *Producer) Ping(ctx context.Context) error {
	return p.client.Ping(ctx)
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
