package kafka

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// TableReader reads a log-compacted topic from the beginning and keeps following
// it, so a service can hold the topic's latest value per key in memory (like a
// Kafka Streams GlobalKTable). It does not join a consumer group: every instance
// reads every partition.
type TableReader struct {
	client   *kgo.Client
	topic    string
	caughtUp chan struct{}
	once     sync.Once
}

// NewTableReader creates a reader for topic.
func NewTableReader(brokers []string, topic, clientID string) (*TableReader, error) {
	if len(brokers) == 0 || topic == "" {
		return nil, errors.New("kafka table reader: brokers and topic are required")
	}
	client, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.ClientID(clientID),
		kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.FetchMaxBytes(8<<20),
	)
	if err != nil {
		return nil, fmt.Errorf("kafka table reader: %w", err)
	}
	return &TableReader{client: client, topic: topic, caughtUp: make(chan struct{})}, nil
}

// CaughtUp is closed once every record that existed when Run started has been
// applied.
func (t *TableReader) CaughtUp() <-chan struct{} { return t.caughtUp }

// Run applies every record to apply, in offset order per partition, until ctx is
// cancelled. apply is called from a single goroutine.
func (t *TableReader) Run(ctx context.Context, apply func(Message)) error {
	defer t.client.Close()
	end, err := t.endOffsets(ctx)
	if err != nil {
		return err
	}
	pending := map[int32]int64{}
	for p, o := range end {
		if o > 0 {
			pending[p] = o
		}
	}
	t.markIfDone(pending)
	for {
		fetches := t.client.PollFetches(ctx)
		if ctx.Err() != nil || fetches.IsClientClosed() {
			return nil
		}
		var fetchErr error
		fetches.EachError(func(_ string, p int32, err error) {
			fetchErr = errors.Join(fetchErr, fmt.Errorf("fetch %s/%d: %w", t.topic, p, err))
		})
		if fetchErr != nil {
			return fetchErr
		}
		fetches.EachRecord(func(r *kgo.Record) {
			apply(message(r))
			if want, ok := pending[r.Partition]; ok && r.Offset+1 >= want {
				delete(pending, r.Partition)
			}
		})
		t.markIfDone(pending)
	}
}

func (t *TableReader) markIfDone(pending map[int32]int64) {
	if len(pending) == 0 {
		t.once.Do(func() { close(t.caughtUp) })
	}
}

// endOffsets returns each partition's current end offset.
func (t *TableReader) endOffsets(ctx context.Context) (map[int32]int64, error) {
	meta := kmsg.NewPtrMetadataRequest()
	mt := kmsg.NewMetadataRequestTopic()
	mt.Topic = kmsg.StringPtr(t.topic)
	meta.Topics = append(meta.Topics, mt)
	resp, err := meta.RequestWith(ctx, t.client)
	if err != nil {
		return nil, fmt.Errorf("kafka metadata: %w", err)
	}
	if len(resp.Topics) != 1 || resp.Topics[0].ErrorCode != 0 {
		return nil, fmt.Errorf("kafka metadata: topic %q not found", t.topic)
	}
	var parts []int32
	for _, p := range resp.Topics[0].Partitions {
		parts = append(parts, p.Partition)
	}
	c := &Consumer{client: t.client}
	return c.ListOffsets(ctx, t.topic, parts, OffsetLatest)
}
