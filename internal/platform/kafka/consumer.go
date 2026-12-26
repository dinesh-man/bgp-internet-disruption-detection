package kafka

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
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

// AssignmentHandler manages partition positions itself instead of relying on
// offsets committed to Kafka, for consumers that save their own state together
// with the position (such as the detector's checkpoints).
type AssignmentHandler interface {
	// Assigned is called when partitions are assigned. They start paused; call
	// Consumer.ResumeAt once their state is ready.
	Assigned(partitions []int32)
	// Revoked is called before partitions are handed to another member; their
	// state may still be saved. Lost partitions (already owned elsewhere) are
	// reported with lost=true and must not be saved.
	Revoked(ctx context.Context, partitions []int32, lost bool)
}

// ConsumerConfig configures a Consumer.
type ConsumerConfig struct {
	Brokers  []string
	Group    string
	Topics   []string
	ClientID string
	// MaxPollRecords bounds how many records one batch contains.
	MaxPollRecords int
	// Assignment, when set, hands partition positions to the caller: offsets are
	// never committed. Only a single topic is supported in this mode.
	Assignment AssignmentHandler
	// OnRevoked, when set (and Assignment is not), is told which partitions were
	// revoked or lost, so per-partition state can be dropped. Offsets are still
	// committed as usual.
	OnRevoked func(partitions []int32)
}

// Consumer reads topics as a member of a consumer group with at-least-once
// delivery: offsets are committed only after a batch's output is durable, so a
// crash leads to re-processing, never to loss.
type Consumer struct {
	client   *kgo.Client
	brokers  []string
	maxPoll  int
	commitTO time.Duration
	commit   bool
}

// NewConsumer creates a consumer group member. A group without committed offsets
// starts at the earliest retained record.
func NewConsumer(cfg ConsumerConfig) (*Consumer, error) {
	if len(cfg.Brokers) == 0 || cfg.Group == "" || len(cfg.Topics) == 0 {
		return nil, errors.New("kafka consumer: brokers, group and topics are required")
	}
	if cfg.Assignment != nil && len(cfg.Topics) != 1 {
		return nil, errors.New("kafka consumer: assignment handling supports one topic")
	}
	var opts []kgo.Opt
	if f := cfg.OnRevoked; f != nil && cfg.Assignment == nil {
		hook := func(_ context.Context, _ *kgo.Client, m map[string][]int32) {
			var parts []int32
			for _, ps := range m {
				parts = append(parts, ps...)
			}
			if len(parts) > 0 {
				f(parts)
			}
		}
		opts = append(opts, kgo.OnPartitionsRevoked(hook), kgo.OnPartitionsLost(hook))
	}
	if h := cfg.Assignment; h != nil {
		topic := cfg.Topics[0]
		opts = append(opts,
			kgo.OnPartitionsAssigned(func(_ context.Context, cl *kgo.Client, m map[string][]int32) {
				if parts := m[topic]; len(parts) > 0 {
					cl.PauseFetchPartitions(map[string][]int32{topic: parts})
					h.Assigned(parts)
				}
			}),
			kgo.OnPartitionsRevoked(func(ctx context.Context, _ *kgo.Client, m map[string][]int32) {
				if parts := m[topic]; len(parts) > 0 {
					h.Revoked(ctx, parts, false)
				}
			}),
			kgo.OnPartitionsLost(func(ctx context.Context, _ *kgo.Client, m map[string][]int32) {
				if parts := m[topic]; len(parts) > 0 {
					h.Revoked(ctx, parts, true)
				}
			}),
		)
	}
	client, err := kgo.NewClient(append(opts,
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
	)...)
	if err != nil {
		return nil, fmt.Errorf("kafka consumer: %w", err)
	}
	maxPoll := cfg.MaxPollRecords
	if maxPoll <= 0 {
		maxPoll = 5_000
	}
	return &Consumer{client: client, brokers: cfg.Brokers, maxPoll: maxPoll, commitTO: 10 * time.Second, commit: cfg.Assignment == nil}, nil
}

// ResumeAt starts consuming the given partitions of topic at the given offsets.
func (c *Consumer) ResumeAt(topic string, offsets map[int32]int64) {
	set := make(map[int32]kgo.EpochOffset, len(offsets))
	parts := make([]int32, 0, len(offsets))
	for p, o := range offsets {
		set[p] = kgo.EpochOffset{Epoch: -1, Offset: o}
		parts = append(parts, p)
	}
	c.client.SetOffsets(map[string]map[int32]kgo.EpochOffset{topic: set})
	c.client.ResumeFetchPartitions(map[string][]int32{topic: parts})
}

// Pause stops fetching the given partitions until ResumeAt.
func (c *Consumer) Pause(topic string, partitions []int32) {
	c.client.PauseFetchPartitions(map[string][]int32{topic: partitions})
}

// Special timestamps for ListOffsets.
const (
	OffsetEarliest int64 = -2
	OffsetLatest   int64 = -1
)

// ListOffsets returns, per partition, the first offset whose record timestamp is
// at or after millis (Unix milliseconds), or the earliest/latest offset for
// OffsetEarliest/OffsetLatest. Partitions with no such record get the latest offset.
func (c *Consumer) ListOffsets(ctx context.Context, topic string, partitions []int32, millis int64) (map[int32]int64, error) {
	req := kmsg.NewPtrListOffsetsRequest()
	t := kmsg.NewListOffsetsRequestTopic()
	t.Topic = topic
	for _, p := range partitions {
		rp := kmsg.NewListOffsetsRequestTopicPartition()
		rp.Partition, rp.Timestamp = p, millis
		t.Partitions = append(t.Partitions, rp)
	}
	req.Topics = append(req.Topics, t)
	shards := c.client.RequestSharded(ctx, req)
	out := make(map[int32]int64, len(partitions))
	var missing []int32
	for _, sh := range shards {
		if sh.Err != nil {
			return nil, fmt.Errorf("list offsets: %w", sh.Err)
		}
		for _, rt := range sh.Resp.(*kmsg.ListOffsetsResponse).Topics { //nolint:forcetypeassert // request type above
			for _, rp := range rt.Partitions {
				if err := kerr.ErrorForCode(rp.ErrorCode); err != nil {
					return nil, fmt.Errorf("list offsets %s/%d: %w", topic, rp.Partition, err)
				}
				if rp.Offset < 0 {
					missing = append(missing, rp.Partition)
					continue
				}
				out[rp.Partition] = rp.Offset
			}
		}
	}
	if len(missing) > 0 && millis != OffsetLatest {
		latest, err := c.ListOffsets(ctx, topic, missing, OffsetLatest)
		if err != nil {
			return nil, err
		}
		maps.Copy(out, latest)
	}
	return out, nil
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

	if !c.commit {
		return nil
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

// RecordTimes returns the timestamp of the record at each given offset, using a
// short-lived client so the group's own positions are untouched.
func (c *Consumer) RecordTimes(ctx context.Context, topic string, offsets map[int32]int64) (map[int32]time.Time, error) {
	out := make(map[int32]time.Time, len(offsets))
	if len(offsets) == 0 {
		return out, nil
	}
	at := make(map[int32]kgo.Offset, len(offsets))
	for p, o := range offsets {
		at[p] = kgo.NewOffset().At(o)
	}
	client, err := kgo.NewClient(kgo.SeedBrokers(c.brokers...),
		kgo.ConsumePartitions(map[string]map[int32]kgo.Offset{topic: at}), kgo.FetchMaxBytes(1<<20))
	if err != nil {
		return nil, fmt.Errorf("kafka record times: %w", err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for len(out) < len(offsets) {
		fetches := client.PollFetches(ctx)
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("kafka record times: %w", err)
		}
		fetches.EachRecord(func(r *kgo.Record) {
			if _, ok := out[r.Partition]; !ok && r.Offset >= offsets[r.Partition] {
				out[r.Partition] = r.Timestamp.UTC()
			}
		})
	}
	return out, nil
}
