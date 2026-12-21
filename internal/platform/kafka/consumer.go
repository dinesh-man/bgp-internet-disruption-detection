package kafka

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"golang.org/x/sync/errgroup"
)

// Message is a consumed Kafka record.
type Message struct {
	Topic     string
	Partition int32
	Offset    int64
	Key       []byte
	Value     []byte
	Headers   []Header
	Timestamp time.Time
}

// Header returns the value of the first header named key, or "".
func (m Message) Header(key string) string {
	for _, h := range m.Headers {
		if h.Key == key {
			return h.Value
		}
	}
	return ""
}

// Handler processes consumed messages.
type Handler interface {
	// HandlePartition processes one partition's messages from a poll, in offset
	// order. Different partitions are handled concurrently. It returns an error
	// only for failures that must stop consumption (the batch is then not committed).
	HandlePartition(ctx context.Context, msgs []Message) error
	// Flush is called after every partition of a poll has been handled. It must not
	// return until all output for the batch is durable; offsets are committed only
	// if it succeeds.
	Flush(ctx context.Context) error
}

// ConsumerConfig configures a Consumer.
type ConsumerConfig struct {
	Brokers  []string
	Group    string
	Topics   []string
	ClientID string
	// MaxPollRecords bounds how many records one batch contains.
	MaxPollRecords int
}

// Consumer reads topics as a member of a consumer group with at-least-once
// delivery: offsets are committed only after a batch's output is durable, so a
// crash leads to re-processing, never to loss.
type Consumer struct {
	client   *kgo.Client
	maxPoll  int
	commitTO time.Duration
}

// NewConsumer creates a consumer group member. A group without committed offsets
// starts at the earliest retained record.
func NewConsumer(cfg ConsumerConfig) (*Consumer, error) {
	if len(cfg.Brokers) == 0 || cfg.Group == "" || len(cfg.Topics) == 0 {
		return nil, errors.New("kafka consumer: brokers, group and topics are required")
	}
	client, err := kgo.NewClient(
		kgo.SeedBrokers(cfg.Brokers...),
		kgo.ClientID(cfg.ClientID),
		kgo.ConsumerGroup(cfg.Group),
		kgo.ConsumeTopics(cfg.Topics...),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.Balancers(kgo.CooperativeStickyBalancer()),
		kgo.DisableAutoCommit(),
		// No rebalance can take partitions away while a polled batch is processed.
		kgo.BlockRebalanceOnPoll(),
		// Bound memory held in fetched-but-unprocessed data. These limits count
		// compressed bytes; zstd batches expand several times when decoded.
		kgo.FetchMaxBytes(8<<20),
		kgo.FetchMaxPartitionBytes(1<<20),
	)
	if err != nil {
		return nil, fmt.Errorf("kafka consumer: %w", err)
	}
	maxPoll := cfg.MaxPollRecords
	if maxPoll <= 0 {
		maxPoll = 5_000
	}
	return &Consumer{client: client, maxPoll: maxPoll, commitTO: 10 * time.Second}, nil
}

// Run consumes until ctx is cancelled or the handler fails. Each poll is processed
// as a batch: partitions are handled concurrently, the handler flushes its output,
// then the batch's offsets are committed. On return the consumer leaves the group.
func (c *Consumer) Run(ctx context.Context, h Handler) error {
	// Plain Close would hang if shutdown interrupts a poll that returned records
	// while rebalances are blocked (BlockRebalanceOnPoll).
	defer c.client.CloseAllowingRebalance()
	for {
		fetches := c.client.PollRecords(ctx, c.maxPoll)
		if ctx.Err() != nil || fetches.IsClientClosed() {
			return nil
		}
		if err := c.processBatch(ctx, fetches, h); err != nil {
			return err
		}
	}
}

func (c *Consumer) processBatch(ctx context.Context, fetches kgo.Fetches, h Handler) error {
	defer c.client.AllowRebalance()

	var fetchErr error
	fetches.EachError(func(topic string, partition int32, err error) {
		fetchErr = errors.Join(fetchErr, fmt.Errorf("fetch %s/%d: %w", topic, partition, err))
	})
	if fetchErr != nil && !errors.Is(fetchErr, context.Canceled) {
		return fetchErr
	}
	if fetches.Empty() {
		return nil
	}

	// Handlers get the consumer's context rather than a per-batch one: records they
	// enqueue are tied to it and must stay deliverable until Flush, after the
	// partition goroutines have returned. It is cancelled only on shutdown, in which
	// case the batch is not committed and is re-processed after restart.
	var g errgroup.Group
	fetches.EachPartition(func(p kgo.FetchTopicPartition) {
		if len(p.Records) == 0 {
			return
		}
		msgs := make([]Message, len(p.Records))
		for i, r := range p.Records {
			msgs[i] = message(r)
		}
		g.Go(func() error { return h.HandlePartition(ctx, msgs) })
	})
	if err := g.Wait(); err != nil {
		return fmt.Errorf("handle batch: %w", err)
	}
	if err := h.Flush(ctx); err != nil {
		return fmt.Errorf("flush batch: %w", err)
	}

	// Commit even while shutting down: the batch's output is already durable.
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.commitTO)
	defer cancel()
	if err := c.client.CommitUncommittedOffsets(commitCtx); err != nil {
		return fmt.Errorf("commit offsets: %w", err)
	}
	return nil
}

// Ping checks that at least one broker is reachable.
func (c *Consumer) Ping(ctx context.Context) error {
	return c.client.Ping(ctx)
}

func message(r *kgo.Record) Message {
	m := Message{
		Topic: r.Topic, Partition: r.Partition, Offset: r.Offset,
		Key: r.Key, Value: r.Value, Timestamp: r.Timestamp,
	}
	if len(r.Headers) > 0 {
		m.Headers = make([]Header, len(r.Headers))
		for i, h := range r.Headers {
			m.Headers[i] = Header{Key: h.Key, Value: string(h.Value)}
		}
	}
	return m
}
